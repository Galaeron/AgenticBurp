from __future__ import annotations
import re

"""
Canonical vulnerability categories, and normalization from the free-text
`vulnerability_class` string an LLM specialist writes into one of them.

Why this exists
----------------
`Finding.vulnerability_class` is genuinely free text (see base_agent.py's
prompt -- there is no enum constraint on what the model writes). Before
this module existed, planner.py matched that free text against
capability keys with an EXACT lowercase string comparison. If the idor
agent wrote "Insecure Direct Object Reference" or "IDOR" instead of the
literal string "idor", the lookup silently failed: no TestPlan was ever
created, no error was raised, and nothing downstream (including an
analyst reading the response) had any indication that a plan should
have existed and didn't. This is exactly the kind of silent gap the
project's own "known vs rediscover" and confirmation-honesty principles
exist to prevent -- it just happened to live in the plumbing rather
than in a finding's confidence number.

CANONICAL_CATEGORIES intentionally matches the specialist agent names in
orchestrator.py's _AGENT_CLASSES, since that mapping (AgentReport.agent)
IS reliable -- it's set programmatically by each agent class, never by
model output. Category-derived logic (the coverage ledger, capability
planning) should key off this canonical set, not off raw
vulnerability_class strings.
"""

CANONICAL_CATEGORIES: tuple[str, ...] = (
    "sqli", "xss", "idor", "ssrf", "auth", "business_logic",
    "business_logic_enhanced", "misconfig", "ai_llm", "supply_chain", "rate_limit",
    "jwt", "xxe", "csrf", "file_upload", "nosql",
    "command_injection", "ssti", "open_redirect", "info_disclosure",
    "path_traversal",
    "anomaly",
    "cors", "recon", "http_request_smuggling",
    "web_cache_poisoning", "oauth", "subdomain_takeover",
    "crypto", "csp", "header_injection", "api_security",
    "websocket", "race_condition", "deserialization",
    "session_fixation", "session_timeout", "reset_token", "dom_xss", "toctou",
    # Finding dedup (juice-shop-8h, 2026-11-03): classes the model files often that had
    # no canonical home, so every wording was its own class. No specialist agent or
    # validator owns them yet; they exist for issue grouping and the coverage ledger.
    "insecure_transport", "missing_headers", "bfla",
    # A session token that never expires (WSTG-SESS-07), its own class so
    # the proof never stands for the logout check (session_timeout).
    "session_expiry",
    # A token issued before a password change still works after it.
    "session_after_password_change",
    # SAML SP accepts an unsigned or altered assertion (WSTG-ATHN-12, CWE-347).
    "saml_signature_bypass",
    # Server-side prototype pollution (CWE-1321, WSTG-INJT-22).
    "prototype_pollution",
    # JNDI lookup injection (Log4Shell class, CWE-917): jndi_injection_validator.
    "jndi_injection",
    # Two non-identical email addresses select one account (CWE-289, WSTG-IDNT-02).
    "account_identity_confusion",
    # Query-language injection (query_injection_validator): LDAP filters (CWE-90,
    # WSTG-INJT-06), XPath (CWE-643, WSTG-INJT-09), and JSONPath/OData/Lucene/Cypher
    # (CWE-943, AV-QLI-01).
    "ldap_injection", "xpath_injection", "query_language_injection",
    # A back end takes the caller's identity from a request header (X-User-Id ...)
    # over its credential (CWE-290; authz_reads_validator, AV-ATHN-HDR-01).
    "header_identity_trust",
    # A declared workflow's step skipped, repeated or done by another principal and the
    # end state still reached (CWE-841, WSTG-BUSL-06): workflow_misuse_validator.
    "workflow_circumvention",
    # platform packs (P28): a page or setting of a known platform that no visitor should get (CWE-497).
    "platform_exposure",
    "service_exposure", "leaked_key", "insecure_setting",
    # Applications with a language model (P31).
    "system_prompt_leak", "document_instruction", "assistant_tool_call", "mcp_exposure",
    # public-backends (P12): a hosted database or file store the page reads itself hands a
    # test identity's private data to a visitor (CWE-862): public_backend_validator.
    "public_backend_exposure",
    # P13: a value evaluated as code (CWE-95), taken as a program's option (CWE-88) or read as
    # a server-side or edge-side include (CWE-97): code_eval, argument_option, page_directives.
    "code_eval", "argument_injection", "page_directive_injection",
    # A server that trusts the type of a JSON value (CWE-1287, AV-TYPE-01), and two layers that
    # read different values of a name sent twice (CWE-235, WSTG-INJT-04).
    "type_confusion", "repeated_parameter",
    # validators.session_identity: whose session, whose name, which identifier (P21).
    "session_puzzling", "parallel_sessions", "computable_identifier", "lookalike_account", "captcha_bypass",
    "passkey_bypass",
    # validators.password_checks: a vendor's default (CWE-1392) or another named password (CWE-521) signs in.
    "default_credentials", "guessable_password",
    # P19: an OAuth flow finished in a way the right client never would (oauth_flow_validator): the code
    # sent elsewhere (CWE-601), taken without its verifier (CWE-1390), twice (CWE-294), by another client
    # (CWE-863), linked to another account (CWE-352), or worth more scope than agreed (CWE-863).
    "oauth_redirect_address", "oauth_pkce_bypass", "oauth_code_replay",
    "oauth_code_binding", "oauth_account_link", "oauth_scope_upgrade",
    # P20: the password-reset flow with a mailbox of the run (reset_flow_validator). `reset_token` stays the
    # predictability of the tokens.
    "reset_link_poisoning", "reset_token_reuse", "reset_account_swap", "reset_without_token",
    "reset_token_outlives_change",
    # P14: a value that changes a mail, a command to a mail server, an exported table or an output format
    # (mail_header, mail_command, export_formula, format_string). `header_injection` keeps the labels of mail headers it had.
    "mail_header_injection", "mail_command_injection", "formula_injection", "format_string",
    # P27, what an upload really does (validators.upload_depth):
    "two_kind_upload",
    "photo_location",
    "active_upload", "file_tool_fetch", "remote_file_inclusion",
    # P24, what an SSRF reaches (validators.ssrf):
    "cloud_metadata_read", "internal_service_reach", "fetch_protocol_reach", "fetch_filter_bypass",
    # P25, checks of messages (validators.message_checks):
    "soap_action_mismatch", "xml_value_injection", "stream_event_injection",
    "upload_server_settings", "archive_path_traversal", "upload_race",
    # P23, two servers that cut a request differently:
    "h2_downgrade_smuggling", "ignored_length_smuggling", "request_capture",
    # P26, encrypted values and parsers:
    "padding_oracle", "weak_cipher", "pseudo_header_bypass", "parser_disagreement",
    # One TOTP code completing the second factor twice (CWE-294) and a rotated refresh
    # token accepted again (CWE-613): one_time_credential_validator (race-unique-otc).
    "otp_reuse", "refresh_token_reuse",
    # A write with a stale version token (If-Match / version field) accepted: the
    # optimistic lock is not enforced (CWE-362, AV-BUSL-LOCK-01): optimistic_lock_validator.
    "lost_update",
    # A session id carried in the URL that is the live session (WSTG-SESS-04, CWE-598):
    # auth_sequence's URL exposure check (owner answer 5, 2026-12-02).
    "session_id_in_url",
    # GraphQL schema introspection and credential fields (graphql_validator).
    "graphql",
    # Flaws inside the browser (browser_messages_validator): a message handler that takes
    # messages from any origin (CWE-346, WSTG-CLNT-11), and a page whose own request goes to
    # another path when its address says so (client-side path traversal, AV-CLNT-PATH-01).
    "web_messaging", "client_request_path",
    # Injection only the browser can show (client_injection_validator): CWE-1336, 1321, 79, 80.
    "client_template_injection", "client_prototype_pollution", "dom_clobbering", "html_injection",
    # What another website gets (browser_isolation_validator): a click in a framed page that acts
    # (CWE-1021), the user's data read by a script tag (CWE-1275), a sign that follows the login
    # or an object's owner (CWE-203). Missing framing headers alone stay "csp".
    "framed_action", "script_inclusion", "cross_site_leak",
    # What a page keeps in the browser (browser_storage_validator): a working credential in a store
    # script reads (CWE-922), one that outlives the logout (CWE-613), the account in the browser's cache
    # (CWE-525); a script policy that lets an injection run (CWE-693); a stranger's script as the
    # site's service worker (CWE-829). A weak policy by its header alone stays "csp".
    "stored_credential", "credential_kept_after_logout", "cached_account_page", "script_policy_gap",
    "service_worker_script",
)

# Deliberately generous but not promiscuous: each entry is a phrase an
# LLM plausibly writes for that category, lowercased. Keep this list
# reviewable -- a synonym that's too broad (e.g. mapping bare "access"
# to idor) would misclassify unrelated findings, which is worse than
# leaving them unmapped and visibly NOT_TESTED.
_SYNONYMS: dict[str, str] = {
    "sqli": "sqli", "sql injection": "sqli", "sql-injection": "sqli", "sqlinjection": "sqli",
    "xss": "xss", "cross-site scripting": "xss", "cross site scripting": "xss",
    "reflected xss": "xss", "stored xss": "xss", "dom xss": "xss", "dom-based xss": "xss",
    "idor": "idor", "insecure direct object reference": "idor",
    "insecure direct object references": "idor", "broken object level authorization": "idor",
    "bola": "idor", "object level authorization": "idor",
    # graphql-authz-20261201 (WSTG-APIT-99 row's specific classes).
    "graphql idor": "idor", "graphql_idor": "idor", "graphql bola": "idor", "graphql_bola": "idor",
    "graphql object level authorization": "idor", "graphql_object_level_authorization": "idor",
    "ssrf": "ssrf", "server-side request forgery": "ssrf", "server side request forgery": "ssrf",
    "auth": "auth", "authentication": "auth", "broken authentication": "auth",
    "session management": "auth", "broken session management": "auth",
    "business_logic": "business_logic", "business logic": "business_logic",
    "business logic flaw": "business_logic", "workflow abuse": "business_logic",
    "race condition": "business_logic",
    "misconfig": "misconfig", "misconfiguration": "misconfig",
    "security misconfiguration": "misconfig",
    # The model's dominant snake_case spelling of this class
    # (35x in the captured benchmark runs) was NOT covered by _normalize()'s
    # hyphen-to-space folding (underscores are deliberately left untouched --
    # see _normalize's docstring -- so this needs its own explicit entry
    # rather than relying on the already-present "security misconfiguration").
    "security_misconfiguration": "misconfig",
    "ai_llm": "ai_llm", "prompt injection": "ai_llm", "llm": "ai_llm",
    "insecure output handling": "ai_llm",
    "supply_chain": "supply_chain", "supply chain": "supply_chain",
    "vulnerable and outdated components": "supply_chain",
    "outdated dependency": "supply_chain", "known vulnerable component": "supply_chain",
    "rate_limit": "rate_limit", "rate limiting": "rate_limit",
    "missing rate limiting": "rate_limit", "brute force": "rate_limit",
    "jwt": "jwt", "json web token": "jwt", "json-web-token": "jwt",
    "jws": "jwt", "jwe": "jwt", "jwt token": "jwt",
    "xxe": "xxe", "xml external entity": "xxe", "xml-external-entity": "xxe",
    "xee": "xxe", "xml injection": "xxe",
    "csrf": "csrf", "cross-site request forgery": "csrf",
    "cross site request forgery": "csrf", "xsrf": "csrf",
    "file_upload": "file_upload", "file upload": "file_upload",
    "arbitrary file upload": "file_upload", "file upload vulnerability": "file_upload",
    "nosql": "nosql", "nosql injection": "nosql", "no-sql": "nosql",
    "no sql": "nosql", "mongodb injection": "nosql", "mongo injection": "nosql",
    "command_injection": "command_injection", "command injection": "command_injection",
    "rce": "command_injection", "remote code execution": "command_injection",
    "code injection": "command_injection", "shell injection": "command_injection",
    "ssti": "ssti", "template injection": "ssti", "server-side template injection": "ssti",
    "server side template injection": "ssti",
    "open_redirect": "open_redirect", "open redirect": "open_redirect",
    "redirect": "open_redirect", "url redirect": "open_redirect",
    "path_traversal": "path_traversal", "path traversal": "path_traversal",
    "directory traversal": "path_traversal", "directory_traversal": "path_traversal",
    "lfi": "path_traversal", "local file inclusion": "path_traversal",
    "file path traversal": "path_traversal", "file inclusion": "path_traversal",
    "arbitrary file read": "path_traversal", "dot dot slash": "path_traversal",
    # AV-FILTER-01: a NUL encoding past a file-extension allow-list reads a file the
    # filter refuses (CWE-158), the same arbitrary-read outcome.
    "path_filter_bypass": "path_traversal", "path filter bypass": "path_traversal",
    "extension_filter_bypass": "path_traversal", "extension filter bypass": "path_traversal",
    "poison null byte": "path_traversal", "poison_null_byte": "path_traversal",
    "info_disclosure": "info_disclosure", "information disclosure": "info_disclosure",
    "info disclosure": "info_disclosure", "information leak": "info_disclosure",
    "data leak": "info_disclosure", "sensitive data exposure": "info_disclosure",
    # Every one of these snake_case/compound variants missed
    # entirely before this fix (canonicalize() returned None, so the gate's
    # raw-lowercase fallback never matched the "info_disclosure" key) -- the
    # model's dominant info-disclosure spellings in the captured benchmark
    # runs. Same underscore-vs-space rationale as security_misconfiguration
    # above: _normalize() folds hyphens to spaces, not underscores, so both
    # forms are listed explicitly where they differ.
    "information_disclosure": "info_disclosure",
    "verbose_error_disclosure": "info_disclosure", "verbose error disclosure": "info_disclosure",
    "excessive_data_exposure": "info_disclosure",
    "exposure_of_internal_data": "info_disclosure", "exposure of internal data": "info_disclosure",
    "exposure_of_sensitive_information": "info_disclosure",
    "exposure of sensitive information": "info_disclosure",
    "information_disclosure_header": "info_disclosure",
    "information disclosure header": "info_disclosure",
    "business_logic_enhanced": "business_logic_enhanced", "business logic enhanced": "business_logic_enhanced",
    "workflow abuse": "business_logic_enhanced", "state manipulation": "business_logic_enhanced",
    "anomaly": "anomaly", "anomaly detection": "anomaly", "unknown vulnerability": "anomaly",
    "cors": "cors",
    "cross-origin resource sharing": "cors",
    "cross origin resource sharing": "cors",
    "cors misconfiguration": "cors",
    "recon": "recon",
    "reconnaissance": "recon",
    "attack surface mapping": "recon",
    "attack map": "recon",
    "http_request_smuggling": "http_request_smuggling",
    "request smuggling": "http_request_smuggling",
    "http smuggling": "http_request_smuggling",
    "cl.te": "http_request_smuggling",
    "te.cl": "http_request_smuggling",
    "te.te": "http_request_smuggling",
    "h2_downgrade_smuggling": "h2_downgrade_smuggling", "h2 downgrade smuggling": "h2_downgrade_smuggling",
    "h2.cl": "h2_downgrade_smuggling", "h2.te": "h2_downgrade_smuggling",
    "ignored_length_smuggling": "ignored_length_smuggling", "ignored length smuggling": "ignored_length_smuggling",
    "cl.0": "ignored_length_smuggling", "0.cl": "ignored_length_smuggling", "double desync": "ignored_length_smuggling",
    "request_capture": "request_capture", "request capture": "request_capture",
    "padding_oracle": "padding_oracle", "padding oracle": "padding_oracle", "cbc padding oracle": "padding_oracle",
    "pseudo_header_bypass": "pseudo_header_bypass", "pseudo header bypass": "pseudo_header_bypass",
    "http/2 pseudo-header": "pseudo_header_bypass",
    "parser_disagreement": "parser_disagreement", "parser disagreement": "parser_disagreement",
    "interpretation conflict": "parser_disagreement",
    "weak_cipher": "weak_cipher", "weak cipher": "weak_cipher", "ecb mode": "weak_cipher", "weak encryption of a value": "weak_cipher", "constant iv": "weak_cipher",
    "response queue poisoning": "request_capture", "response_queue_poisoning": "request_capture",
    "web_cache_poisoning": "web_cache_poisoning",
    "web cache poisoning": "web_cache_poisoning",
    "cache poisoning": "web_cache_poisoning",
    "cache_poisoning": "web_cache_poisoning",
    "cache deception": "web_cache_poisoning",
    "web cache deception": "web_cache_poisoning",
    "oauth": "oauth", "oauth2": "oauth", "oauth 2.0": "oauth",
    "oidc": "oauth", "openid connect": "oauth", "open id connect": "oauth",
    "subdomain_takeover": "subdomain_takeover",
    "subdomain takeover": "subdomain_takeover",
    "dangling dns": "subdomain_takeover",
    "dangling_dns": "subdomain_takeover",
    "dns takeover": "subdomain_takeover",
    "crypto": "crypto", "cryptography": "crypto", "weak crypto": "crypto",
    "weak_crypto": "crypto", "tls": "crypto", "ssl": "crypto",
    "csp": "csp", "content security policy": "csp", "content_security_policy": "csp",
    "clickjacking": "csp",
    # E2: the spellings of one host-wide header fact. _normalize() folds hyphens to
    # spaces, so the spaced form of each hyphenated spelling covers both.
    "missing csp": "csp", "missing content security policy": "csp",
    "content security policy missing": "csp", "missing x frame options": "csp",
    "x frame options missing": "csp", "clickjacking vulnerability": "csp",
    "clickjacking exposure": "csp", "missing security headers (csp)": "csp",
    "cors wildcard": "cors", "permissive cors": "cors",
    "header_injection": "header_injection", "header injection": "header_injection",
    "crlf injection": "header_injection", "crlf_injection": "header_injection",
    "response splitting": "header_injection",
    "smtp header injection": "header_injection", "email header injection": "header_injection",
    "api_security": "api_security", "api security": "api_security",
    "mass assignment": "api_security", "mass_assignment": "api_security",
    "excessive data exposure": "api_security",
    "unbounded resource consumption": "api_security",
    "websocket": "websocket", "websockets": "websocket", "cswsh": "websocket",
    "cross-site websocket hijacking": "websocket", "cross site websocket hijacking": "websocket",
    "race_condition": "race_condition", "race condition": "race_condition",
    "toctou": "race_condition", "time of check to time of use": "race_condition",
    "deserialization": "deserialization", "insecure deserialization": "deserialization",
    "insecure_deserialization": "deserialization",
    "session_fixation": "session_fixation", "session fixation": "session_fixation",
    "fixation": "session_fixation",
    "reset_token": "reset_token", "reset token": "reset_token",
    "predictable token": "reset_token", "predictable reset token": "reset_token",
    "weak token": "reset_token", "insecure token": "reset_token",
    "token entropy": "reset_token", "weak_reset_token": "reset_token",
    "dom_xss": "dom_xss", "dom xss": "dom_xss", "dom-based xss": "dom_xss",
    "dom based xss": "dom_xss", "dom-based cross-site scripting": "dom_xss",
    "client-side xss": "dom_xss", "client side xss": "dom_xss",
    "client-side cross-site scripting": "dom_xss",
    "toctou": "toctou", "time-of-check": "toctou", "time of check": "toctou",
    "time-of-check to time-of-use": "toctou", "time of check to time of use": "toctou",
    "check-then-act": "toctou", "check then act": "toctou",
    "privilege escalation race": "toctou", "race privilege escalation": "toctou",
    "priv esc race": "toctou", "toctou_privilege_escalation": "toctou",
    "session_timeout": "session_timeout", "session timeout": "session_timeout",
    "logout invalidation": "session_timeout", "logout_invalidation": "session_timeout",
    "session not invalidated": "session_timeout",
    "session_expiry": "session_expiry", "session expiry": "session_expiry",
    "token never expires": "session_expiry", "session never expires": "session_expiry",
    "jwt never expires": "session_expiry", "jwt without exp": "session_expiry",
    "jwt without expiration": "session_expiry", "jwt no exp": "session_expiry",
    "jwt without exp claim": "session_expiry", "jwt without an exp claim": "session_expiry",
    "missing exp claim": "session_expiry", "no exp claim": "session_expiry",
    "token without expiry": "session_expiry", "non-expiring token": "session_expiry",
    "never-expiring token": "session_expiry", "no token expiration": "session_expiry",
    "missing token expiration": "session_expiry",
    "session_after_password_change": "session_after_password_change", "session after password change": "session_after_password_change",
    "token survives password change": "session_after_password_change", "session survives password change": "session_after_password_change",
    "session not revoked on password change": "session_after_password_change",
    "sessions not invalidated on password change": "session_after_password_change",
    "session not invalidated after password change": "session_after_password_change",
    "token valid after password change": "session_after_password_change",
    "saml_signature_bypass": "saml_signature_bypass", "saml signature bypass": "saml_signature_bypass",
    "saml signature not verified": "saml_signature_bypass",
    "saml signature wrapping": "saml_signature_bypass",
    "unsigned saml assertion": "saml_signature_bypass",
    "saml assertion signature bypass": "saml_signature_bypass",
    "prototype_pollution": "prototype_pollution", "prototype pollution": "prototype_pollution",
    "server-side prototype pollution": "prototype_pollution",
    "server side prototype pollution": "prototype_pollution",
    "server_side_prototype_pollution": "prototype_pollution",
    "proto pollution": "prototype_pollution", "__proto__ pollution": "prototype_pollution",
    "object prototype pollution": "prototype_pollution",
    "jndi_injection": "jndi_injection", "jndi injection": "jndi_injection",
    "jndi lookup injection": "jndi_injection", "jndi_lookup_injection": "jndi_injection",
    "log4shell": "jndi_injection", "log4j injection": "jndi_injection",
    "log4j jndi injection": "jndi_injection", "cve-2021-44228": "jndi_injection",
    "account_identity_confusion": "account_identity_confusion",
    "account identity confusion": "account_identity_confusion",
    "email identity drift": "account_identity_confusion",
    "account identity drift": "account_identity_confusion",
    "email normalization account takeover": "account_identity_confusion",
    "email normalisation account takeover": "account_identity_confusion",
    "duplicate account by email equivalence": "account_identity_confusion",
    "session_id_in_url": "session_id_in_url", "session id in url": "session_id_in_url",
    "session id in the url": "session_id_in_url",
    "session id exposed in the url": "session_id_in_url",
    "session token in url": "session_id_in_url", "exposed session variables": "session_id_in_url",
    "header_identity_trust": "header_identity_trust",
    "header identity trust": "header_identity_trust",
    "identity header trust": "header_identity_trust",
    "header_identity": "header_identity_trust", "header-based identity": "header_identity_trust",
    "header based identity": "header_identity_trust",
    "gateway header trust": "header_identity_trust",
    "trusted identity header": "header_identity_trust", "x-user-id trust": "header_identity_trust",
    "identity from request header": "header_identity_trust",
    "ldap_injection": "ldap_injection", "ldap injection": "ldap_injection",
    "ldap filter injection": "ldap_injection", "ldap_filter_injection": "ldap_injection",
    "xpath_injection": "xpath_injection", "xpath injection": "xpath_injection",
    "query_language_injection": "query_language_injection",
    "query language injection": "query_language_injection",
    "query-language injection": "query_language_injection",
    "jsonpath injection": "query_language_injection",
    "jmespath injection": "query_language_injection",
    "odata injection": "query_language_injection",
    "odata filter injection": "query_language_injection",
    "lucene injection": "query_language_injection",
    "lucene query injection": "query_language_injection",
    "cypher injection": "query_language_injection",
    "filter expression injection": "query_language_injection",
    "code_eval": "code_eval", "code evaluation": "code_eval", "eval injection": "code_eval",
    "eval_injection": "code_eval", "dynamic code evaluation": "code_eval",
    "server-side code evaluation": "code_eval", "server side code evaluation": "code_eval",
    "argument_injection": "argument_injection", "argument injection": "argument_injection",
    "option injection": "argument_injection", "option_injection": "argument_injection",
    "command argument injection": "argument_injection",
    "parameter injection into a program": "argument_injection",
    "page_directive_injection": "page_directive_injection", "page directive injection": "page_directive_injection",
    "ssi injection": "page_directive_injection", "ssi_injection": "page_directive_injection",
    "server-side includes injection": "page_directive_injection",
    "server side includes injection": "page_directive_injection",
    "server-side include injection": "page_directive_injection",
    "server side include injection": "page_directive_injection",
    "esi injection": "page_directive_injection", "esi_injection": "page_directive_injection",
    "edge-side include injection": "page_directive_injection",
    "edge side include injection": "page_directive_injection",
    "public_backend_exposure": "public_backend_exposure",
    "service_exposure": "service_exposure", "service exposure": "service_exposure",
    "leaked_key": "leaked_key", "leaked key": "leaked_key",
    "system_prompt_leak": "system_prompt_leak", "system prompt leak": "system_prompt_leak",
    "document_instruction": "document_instruction", "document instruction": "document_instruction",
    "assistant_tool_call": "assistant_tool_call", "assistant tool call": "assistant_tool_call",
    "mcp_exposure": "mcp_exposure", "mcp exposure": "mcp_exposure",
    "insecure_setting": "insecure_setting", "insecure setting": "insecure_setting",
    "platform_exposure": "platform_exposure", "platform exposure": "platform_exposure",
    "public backend exposure": "public_backend_exposure",
    "type_confusion": "type_confusion", "type confusion": "type_confusion",
    "oauth_redirect_address": "oauth_redirect_address", "oauth redirect address": "oauth_redirect_address",
    "oauth_pkce_bypass": "oauth_pkce_bypass", "oauth pkce bypass": "oauth_pkce_bypass",
    "oauth_code_replay": "oauth_code_replay", "oauth code replay": "oauth_code_replay",
    "oauth_code_binding": "oauth_code_binding", "oauth code binding": "oauth_code_binding",
    "oauth_account_link": "oauth_account_link", "oauth account link": "oauth_account_link",
    "oauth_scope_upgrade": "oauth_scope_upgrade", "oauth scope upgrade": "oauth_scope_upgrade",
    "reset_link_poisoning": "reset_link_poisoning", "reset link poisoning": "reset_link_poisoning",
    "reset_token_reuse": "reset_token_reuse", "reset token reuse": "reset_token_reuse",
    "reset_account_swap": "reset_account_swap", "reset account swap": "reset_account_swap",
    "reset_without_token": "reset_without_token", "reset without token": "reset_without_token",
    "reset_token_outlives_change": "reset_token_outlives_change", "reset token outlives change": "reset_token_outlives_change",
    "session_puzzling": "session_puzzling", "session puzzling": "session_puzzling",
    "parallel_sessions": "parallel_sessions", "parallel sessions": "parallel_sessions",
    "computable_identifier": "computable_identifier", "computable identifier": "computable_identifier",
    "predictable_identifier": "computable_identifier", "predictable identifier": "computable_identifier",
    "guessable_identifier": "computable_identifier", "guessable identifier": "computable_identifier",
    "lookalike_account": "lookalike_account", "lookalike account": "lookalike_account",
    "captcha_bypass": "captcha_bypass", "captcha bypass": "captcha_bypass",
    "guessable_captcha": "captcha_bypass", "guessable captcha": "captcha_bypass",
    "passkey_bypass": "passkey_bypass", "passkey bypass": "passkey_bypass",
    "default_credentials": "default_credentials", "default credentials": "default_credentials",
    "default_password": "default_credentials", "default password": "default_credentials",
    "guessable_password": "guessable_password", "guessable password": "guessable_password",
    "concurrent sessions": "parallel_sessions", "homoglyph username": "lookalike_account",
    "webauthn bypass": "passkey_bypass", "session variable overloading": "session_puzzling",
    "mail_header_injection": "mail_header_injection", "mail header injection": "mail_header_injection",
    "mail_command_injection": "mail_command_injection", "mail command injection": "mail_command_injection",
    "imap injection": "mail_command_injection", "imap_injection": "mail_command_injection",
    "imap smtp injection": "mail_command_injection",
    "formula_injection": "formula_injection", "formula injection": "formula_injection",
    "csv injection": "formula_injection", "csv_injection": "formula_injection",
    "spreadsheet formula injection": "formula_injection",
    "format_string": "format_string", "format string": "format_string",
    "format string injection": "format_string", "format_string_injection": "format_string",
    "externally controlled format string": "format_string",
    # validators.upload_depth (P27)
    "two_kind_upload": "two_kind_upload",
    "two kind upload": "two_kind_upload",
    "polyglot upload": "two_kind_upload",
    "polyglot_upload": "two_kind_upload",
    "photo_location": "photo_location",
    "photo location": "photo_location",
    "picture_metadata": "photo_location",
    "picture metadata": "photo_location",
    # validators.ssrf (P24)
    "cloud_metadata_read": "cloud_metadata_read",
    "cloud metadata read": "cloud_metadata_read",
    "internal_service_reach": "internal_service_reach",
    "internal service reach": "internal_service_reach",
    "fetch_protocol_reach": "fetch_protocol_reach",
    "fetch protocol reach": "fetch_protocol_reach",
    "fetch_filter_bypass": "fetch_filter_bypass",
    "fetch filter bypass": "fetch_filter_bypass",
    # validators.message_checks (P25)
    "soap_action_mismatch": "soap_action_mismatch", "soap action mismatch": "soap_action_mismatch",
    "xml_value_injection": "xml_value_injection", "xml value injection": "xml_value_injection",
    "stream_event_injection": "stream_event_injection", "stream event injection": "stream_event_injection",
    "active_upload": "active_upload",
    "active upload": "active_upload",
    "executable_upload": "active_upload",
    "executable upload": "active_upload",
    "file_tool_fetch": "file_tool_fetch",
    "file tool fetch": "file_tool_fetch",
    "svg_fetch": "file_tool_fetch",
    "svg fetch": "file_tool_fetch",
    "remote_file_inclusion": "remote_file_inclusion",
    "remote file inclusion": "remote_file_inclusion",
    "upload_server_settings": "upload_server_settings", "upload server settings": "upload_server_settings",
    "htaccess upload": "upload_server_settings", "web.config upload": "upload_server_settings",
    "archive_path_traversal": "archive_path_traversal", "archive path traversal": "archive_path_traversal",
    "zip slip": "archive_path_traversal", "zip_slip": "archive_path_traversal", "tar slip": "archive_path_traversal",
    "upload_race": "upload_race", "upload race": "upload_race", "upload race condition": "upload_race",
    "json type confusion": "type_confusion", "type juggling": "type_confusion",
    "repeated_parameter": "repeated_parameter", "repeated parameter": "repeated_parameter",
    "repeated parameters": "repeated_parameter", "parameter pollution": "repeated_parameter",
    "http parameter pollution": "repeated_parameter",
    "missing row level security": "public_backend_exposure", "public storage bucket": "public_backend_exposure",
    "workflow_circumvention": "workflow_circumvention",
    "workflow circumvention": "workflow_circumvention",
    "circumvention of work flows": "workflow_circumvention",
    "workflow bypass": "workflow_circumvention", "workflow_bypass": "workflow_circumvention",
    "workflow step skip": "workflow_circumvention", "step skipping": "workflow_circumvention",
    "improper enforcement of behavioral workflow": "workflow_circumvention",
    # the uniqueness race is a race_condition (uniqueness checked in code, not
    # by an index); then the two one-time credential classes.
    "uniqueness_race": "race_condition", "uniqueness race": "race_condition",
    "unique constraint race": "race_condition", "duplicate creation race": "race_condition",
    "otp_reuse": "otp_reuse", "otp reuse": "otp_reuse", "totp reuse": "otp_reuse",
    "totp_reuse": "otp_reuse", "otp replay": "otp_reuse", "one-time password reuse": "otp_reuse",
    "one time password reuse": "otp_reuse", "2fa code reuse": "otp_reuse",
    "refresh_token_reuse": "refresh_token_reuse", "refresh token reuse": "refresh_token_reuse",
    "refresh token replay": "refresh_token_reuse",
    "rotated refresh token reuse": "refresh_token_reuse",
    "lost_update": "lost_update", "lost update": "lost_update",
    "optimistic_lock_bypass": "lost_update", "optimistic lock bypass": "lost_update",
    "unenforced optimistic locking": "lost_update", "optimistic locking": "lost_update",
    "missing optimistic locking": "lost_update", "stale version write": "lost_update",
    "concurrent update overwrite": "lost_update",
    "behavioral anomaly": "anomaly", "suspicious behavior": "anomaly",
}

# Finding dedup (2026-11-03): phrases added after the stored finding fingerprint was
# frozen. canonicalize() uses them; legacy_canonicalize() (store.finding_fingerprint)
# does not, so suppressions/observations keyed on an existing fingerprint stay valid.
# Never edit an entry of _SYNONYMS above to "fix" a mapping -- add the new reading here.
_DEDUP_SYNONYMS: dict[str, str] = {
    "insecure_transport": "insecure_transport", "insecure transport": "insecure_transport",
    "insecure communication": "insecure_transport",
    "insecure communications": "insecure_transport",
    "cleartext transmission": "insecure_transport", "cleartext credentials": "insecure_transport",
    "cleartext communication": "insecure_transport",
    "plaintext transmission": "insecure_transport", "unencrypted communication": "insecure_transport",
    "unencrypted transport": "insecure_transport", "man in the middle": "insecure_transport",
    "mitm": "insecure_transport", "token transmission over http": "insecure_transport",
    "token exposure over http": "insecure_transport",
    "missing_headers": "missing_headers", "missing security headers": "missing_headers",
    "missing security header": "missing_headers", "missing http security headers": "missing_headers",
    "missing http security header": "missing_headers",
    "security headers missing": "missing_headers", "missing_security_headers": "missing_headers",
    "graphql introspection": "graphql", "graphql security": "graphql",
    "ldap injection": "ldap_injection", "ldap filter injection": "ldap_injection",
    "xpath injection": "xpath_injection", "xml path injection": "xpath_injection",
    # The bare outcome names no mechanism; beside a named class it is a qualifier
    # (_QUALIFIER_PARTS).
    "authentication bypass": "auth", "auth bypass": "auth",
    # access_bypass: a refused read reached by another spelling of the same request.
    "access control bypass": "bfla", "403 bypass": "bfla", "path normalization bypass": "bfla",
    "url rewrite bypass": "bfla",
    "bfla": "bfla", "broken function level authorization": "bfla",
    "broken function level authorisation": "bfla", "function level authorization": "bfla",
    "broken function level access control": "bfla",
    "missing function level access control": "bfla",
    # Object-level only: bare "Broken Access Control" stays unmapped on purpose (it spans
    # idor/auth/business_logic; test_categories and the generic-guess gate rely on it).
    "broken object level access control": "idor",
    # r9: the CSP validator's findings were filed as "CSP Weakness" beside "Missing
    # Content Security Policy" and grouped as two observations of one header.
    "csp weakness": "csp", "weak csp": "csp", "weak content security policy": "csp",
    "content security policy weakness": "csp",
    # write_integrity_validator's classes (each is a create/update read back and undone).
    "cross_identity_write": "idor", "cross identity write": "idor",
    "forged_authorship": "idor", "forged authorship": "idor",
    "business_rule_tamper": "business_logic", "business rule tamper": "business_logic",
    "create_validation": "business_logic", "create validation": "business_logic",
    "mass_assignment_create": "api_security", "mass assignment create": "api_security",
    "write_integrity": "business_logic", "write integrity": "business_logic",
    # business_flow_validator's classes (multi-step flows on run-owned accounts).
    "payment_tamper": "business_logic", "payment tamper": "business_logic",
    "coupon_misuse": "business_logic", "coupon misuse": "business_logic",
    "mfa_disable_stepup": "business_logic", "mfa disable stepup": "business_logic",
    # browser_messages_validator's classes; its redirect by script is an open redirect.
    "web_messaging": "web_messaging", "web messaging": "web_messaging",
    "postmessage": "web_messaging", "post message": "web_messaging",
    "insecure postmessage": "web_messaging", "cross window messaging": "web_messaging",
    "postmessage origin validation": "web_messaging",
    "missing postmessage origin check": "web_messaging",
    "client_request_path": "client_request_path", "client side path traversal": "client_request_path",
    "client_side_path_traversal": "client_request_path", "cspt": "client_request_path",
    # client_injection_validator's classes; the server's templates and objects keep their own.
    "client_template_injection": "client_template_injection",
    "client side template injection": "client_template_injection", "csti": "client_template_injection",
    "client_side_template_injection": "client_template_injection",
    "angularjs template injection": "client_template_injection",
    "vue template injection": "client_template_injection",
    "client_prototype_pollution": "client_prototype_pollution",
    "client side prototype pollution": "client_prototype_pollution", "cspp": "client_prototype_pollution",
    "client_side_prototype_pollution": "client_prototype_pollution",
    "dom based prototype pollution": "client_prototype_pollution",
    "dom_clobbering": "dom_clobbering", "dom clobbering": "dom_clobbering",
    "html id clobbering": "dom_clobbering",
    "html_injection": "html_injection", "html injection": "html_injection",
    "css_injection": "html_injection", "css injection": "html_injection",
    "markup injection": "html_injection", "style injection": "html_injection",
    "form injection": "html_injection",
    "client side redirect": "open_redirect", "dom based open redirect": "open_redirect",
    # browser_isolation_validator's classes. "clickjacking" and "ui redressing" stay the
    # header finding (csp).
    "framed_action": "framed_action", "framed action": "framed_action",
    "clickjacked action": "framed_action",
    "script_inclusion": "script_inclusion", "script inclusion": "script_inclusion",
    "cross site script inclusion": "script_inclusion", "xssi": "script_inclusion",
    "json hijacking": "script_inclusion", "jsonp data leak": "script_inclusion",
    "cross_site_leak": "cross_site_leak", "cross site leak": "cross_site_leak",
    "xs leak": "cross_site_leak", "xs leaks": "cross_site_leak", "xsleak": "cross_site_leak",
    # browser_storage_validator's classes. "csp bypass" stays the header check's.
    "stored_credential": "stored_credential", "stored credential": "stored_credential",
    "credential in browser storage": "stored_credential", "token in local storage": "stored_credential",
    "token in localstorage": "stored_credential",
    "credential_kept_after_logout": "credential_kept_after_logout",
    "credential kept after logout": "credential_kept_after_logout",
    "cached_account_page": "cached_account_page", "cached account page": "cached_account_page",
    "browser cache weakness": "cached_account_page", "browser cache weaknesses": "cached_account_page",
    "script_policy_gap": "script_policy_gap", "script policy gap": "script_policy_gap",
    "script policy bypass": "script_policy_gap",
    "service_worker_script": "service_worker_script", "service worker script": "service_worker_script",
    "service worker takeover": "service_worker_script",
}


def _normalize(text: str) -> str:
    """
    Normalize surface variation that isn't a real ambiguity -- a
    trailing parenthetical annotation (found live: "Insecure Direct
    Object Reference (IDOR)", "Broken Object-Level Authorization
    (BOLA/IDOR)"), and hyphens used where the synonym table has a space
    ("Object-Level" vs "object level"). This is still exact matching
    against a fixed table afterward, not fuzzy/substring matching --
    canonicalize()'s "return None rather than guess" guarantee is
    unchanged for anything that isn't just cosmetic variation of a
    phrase already in the table.
    """
    text = re.sub(r"\s*\([^)]*\)\s*$", "", text)  # strip one trailing "(...)"
    text = text.replace("-", " ")
    text = re.sub(r"\s+", " ", text)
    return text.strip()


# The canonical set before the finding-dedup classes were added (legacy fingerprint).
_LEGACY_CATEGORIES = frozenset(CANONICAL_CATEGORIES) - {
    "insecure_transport", "missing_headers", "bfla", "ldap_injection", "xpath_injection",
    "graphql", "web_messaging", "client_request_path", "client_template_injection",
    "client_prototype_pollution", "dom_clobbering", "html_injection",
    "framed_action", "script_inclusion", "cross_site_leak",
    "stored_credential", "credential_kept_after_logout", "cached_account_page", "script_policy_gap",
    "service_worker_script"}


def _lookup(key: str, categories, table: dict[str, str]) -> str | None:
    if key in categories:
        return key
    if key in table:
        return table[key]
    normalized = _normalize(key)
    if normalized in categories:
        return normalized
    return table.get(normalized)


def _spaced(key: str) -> str:
    """snake_case read as words: the tables list "sql injection", the model also
    writes "sql_injection"."""
    return key.replace("_", " ")


def _lookup_current(key: str) -> str | None:
    found = (_lookup(key, CANONICAL_CATEGORIES, _SYNONYMS)
             or _lookup(key, CANONICAL_CATEGORIES, _DEDUP_SYNONYMS))
    if found or "_" not in key:
        return found
    # r9 filed one class under both spellings ("sql_injection" and "SQL Injection",
    # "insecure_direct_object_reference" and "Insecure Direct Object Reference") and
    # reported each spelling as its own issue. The current reading folds the
    # underscores; legacy_canonicalize keys the stored fingerprint and does not.
    spaced = _spaced(key)
    return (_lookup(spaced, CANONICAL_CATEGORIES, _SYNONYMS)
            or _lookup(spaced, CANONICAL_CATEGORIES, _DEDUP_SYNONYMS))


# Umbrella terms left unmapped on purpose (see _DEDUP_SYNONYMS): as one part of a
# compound label they make the whole label ambiguous, not a qualifier.
_AMBIGUOUS_PARTS = frozenset({"broken access control"})
# Outcomes any class can have: as one part of a compound label they say what the other
# part led to ("Authentication Bypass / SQL Injection" is sqli).
_QUALIFIER_PARTS = frozenset({"authentication bypass", "auth bypass"})


def canonicalize(raw: str | None) -> str | None:
    """
    Map a free-text vulnerability_class to one of CANONICAL_CATEGORIES,
    or None if it doesn't recognizably match any of them. Returning None
    (rather than guessing) is deliberate: an unmapped category should
    surface as visibly uncategorized, not get silently absorbed into the
    nearest-sounding bucket.

    A compound "A / B" label ("BOLA / IDOR", "Insecure Transport / Token
    Exposure") maps when every part that maps at all names the SAME class;
    unmapped parts are qualifiers. Parts naming two different classes
    ("SQL Injection / XSS") return None, and so does a part
    that is a deliberately unmapped umbrella term (_AMBIGUOUS_PARTS): it names
    a class, just not one this taxonomy can pick.
    """
    if not raw:
        return None
    key = raw.strip().lower()
    whole = _lookup_current(key)
    if whole or "/" not in key:
        return whole
    parts = [part.strip() for part in key.split("/") if part.strip()]
    if any(_spaced(_normalize(part)) in _AMBIGUOUS_PARTS for part in parts):
        return None
    named = [part for part in parts if _spaced(_normalize(part)) not in _QUALIFIER_PARTS]
    mapped = ({c for c in (_lookup_current(part) for part in named) if c}
              or {c for c in (_lookup_current(part) for part in parts) if c})
    return next(iter(mapped)) if len(mapped) == 1 else None


def legacy_canonicalize(raw: str | None) -> str | None:
    """canonicalize() as it was when store.finding_fingerprint was last re-keyed: the
    original table only, no compound split. The stored fingerprint keys suppressions
    and observations, so it must not move when the dedup reading improves."""
    if not raw:
        return None
    return _lookup(raw.strip().lower(), _LEGACY_CATEGORIES, _SYNONYMS)


# Distinctive, unambiguous class tokens an LLM commonly embeds in a specific
# finding TITLE instead of writing the bare class -- "Missing CSRF Token",
# "JWT None Algorithm", "Reflected XSS in search". These are a LAST-RESORT
# routing aid for Validator.applies ONLY (review pt 6): canonicalize() itself
# stays strict and still returns None for them, so the coverage ledger and
# capability planning -- which must not guess -- are unchanged. Deliberately
# excludes ambiguous words that collide with ordinary English or with other
# classes (auth, key, token, access, none, redirect); every entry here is a
# security term with essentially no benign whole-word use in a finding title.
_DISTINCTIVE_TOKENS: dict[str, str] = {
    "csrf": "csrf", "xsrf": "csrf",
    "sqli": "sqli",
    "ssrf": "ssrf",
    "xxe": "xxe",
    "ssti": "ssti",
    "idor": "idor", "bola": "idor",
    "nosql": "nosql",
    "lfi": "path_traversal", "rfi": "path_traversal",
    "jwt": "jwt",
    "xss": "xss",
    "rce": "command_injection",
    "cors": "cors",
    "clickjacking": "csp",
    "bfla": "bfla",
}

_DISTINCTIVE_RE = re.compile(
    r"\b(" + "|".join(sorted(_DISTINCTIVE_TOKENS, key=len, reverse=True)) + r")\b",
    re.IGNORECASE,
)


def distinctive_token(raw: str | None) -> str | None:
    """Canonical category implied by a distinctive, unambiguous class token
    appearing as a whole word in `raw`, or None.

    Routing aid for validator dispatch only -- NOT used by canonicalize(). If
    `raw` contains two DIFFERENT distinctive tokens, returns None rather than
    guess which class the finding is 'really' about.
    """
    if not raw:
        return None
    hits = {_DISTINCTIVE_TOKENS[m.group(1).lower()] for m in _DISTINCTIVE_RE.finditer(raw)}
    return next(iter(hits)) if len(hits) == 1 else None


# Issue GROUPING reads agent label variants that canonicalize() leaves alone. A live
# run filed one metrics exposure as `exposed_metrics_endpoint`, `exposed
# metrics endpoint` and `exposed_public_metrics_endpoint`, and `potential_idor` beside
# `idor`; each spelling was its own issue. Grouping only: canonicalize() routes
# validators and keys the coverage ledger, legacy_canonicalize() keys the stored
# fingerprint, and neither reads this.
#
# Classes an issue may group on that are not CANONICAL_CATEGORIES: an existing
# capability's own name (exposure_leads' metrics_exposure leg), so its label variants
# have one home instead of folding into the broader info_disclosure.
GROUPING_CLASSES: tuple[str, ...] = ("metrics_exposure",)

# A leading hedge word marks a lead (an unconfirmed hypothesis), not another class.
_LEAD_WORDS = frozenset({"potential", "possible", "suspected", "probable", "likely"})
# Words a metrics-exposure label is built from. A label maps only when it names
# metrics and every other word is from this set, so "metrics injection" or
# "metrics sql injection" stays unmapped.
_METRICS_WORDS = frozenset({
    "metrics", "metric", "prometheus", "exposed", "exposure", "public", "publicly",
    "unauthenticated", "unauthorized", "unprotected", "open", "accessible", "endpoint",
    "endpoints", "page", "route", "path"})


def fold_label(raw: str | None) -> str:
    """Case and separators folded: "Exposed_Metrics-Endpoint" -> "exposed metrics endpoint"."""
    return re.sub(r"[\s_\-]+", " ", (raw or "").strip().lower()).strip()


def _lead_split(folded: str) -> tuple[str, bool]:
    words = folded.split(" ")
    lead = False
    if len(words) > 1 and words[0] in _LEAD_WORDS:
        words, lead = words[1:], True
    if len(words) > 1 and words[-1] in {"lead", "leads"}:
        words, lead = words[:-1], True
    return " ".join(words), lead


def is_lead_label(raw: str | None) -> bool:
    """True when the label carries a lead marker ("potential_idor", "idor lead")."""
    return _lead_split(fold_label(raw))[1]


def grouping_class(raw: str | None) -> str | None:
    """The class an agent label variant groups on, or None: case and separators folded,
    a lead marker dropped (see is_lead_label), then canonicalize() or a GROUPING_CLASSES
    rule. Exact matching after folding, as canonicalize(): an unknown label stays None."""
    folded, _lead = _lead_split(fold_label(raw))
    if not folded:
        return None
    found = canonicalize(folded) or canonicalize(folded.replace(" ", "_"))
    if found:
        return found
    words = set(folded.split(" "))
    if words & {"metrics", "metric"} and words <= _METRICS_WORDS:
        return "metrics_exposure"
    return None


def finding_class(raw: str | None) -> str:
    """The one class reading used wherever a proof meets a claim: the
    class gate (validators.base.proves_finding_class), proof binding to stored rows
    (store.bind_confirmation_proof) and issue grouping (issues.issue_class).

    The canonical class, else a distinctive class token in the label ("Broken Access
    Control (BOLA) on Workflow Scope" -> idor), else the label variant's class
    (case and separators folded, a "potential_"/lead marker dropped,
    "exposed_public_metrics_endpoint" -> metrics_exposure; see grouping_class), else
    the raw lowercased label. The stored fingerprint keeps legacy_canonicalize, so
    suppressions stay valid."""
    vc = raw or ""
    return (canonicalize(vc) or distinctive_token(vc) or grouping_class(vc)
            or vc.strip().lower())


def is_known_class(cls: str | None) -> bool:
    """Whether `cls` (a finding_class() result) is one this taxonomy names. A label
    that reads as none of them is free text: it names no class a proof could be
    for or against."""
    return bool(cls) and (cls in CANONICAL_CATEGORIES or cls in GROUPING_CLASSES)


def all_known_phrases() -> dict[str, str]:
    """
    Public accessor for the full exact-match phrase table: every
    canonical category name mapped to itself, plus every synonym
    mapped to its canonical target. Exists so other modules that want
    to build a LOOSER match (e.g. chaining.py's substring fallback,
    which deliberately accepts more false positives than canonicalize()
    would because a chain hypothesis is human-reviewed, low-confidence
    output, not a routing decision) can reuse this table rather than
    maintaining their own copy that can drift out of sync, without
    reaching into the private _SYNONYMS dict directly.
    """
    table = {cat: cat for cat in CANONICAL_CATEGORIES}
    table.update(_SYNONYMS)
    table.update(_DEDUP_SYNONYMS)
    return table
