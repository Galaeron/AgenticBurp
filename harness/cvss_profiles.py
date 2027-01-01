"""CVSS 3.1 metrics of a finding, from harness facts only (cvss-calibration-20261130).

c1: a finding's identity and class come from the harness, so its CVSS metrics do too. The
inputs are the harness's class reading (categories.finding_class), the confirming leg's
name (`validator`, from the linked proof), the principal the proof ran as (`principal_id`,
from the proof's case), the request method of the capture, and what the leg itself wrote
as the proof's observed result (`proof_observed_result`, a validator summary). A model's
severity, summary, evidence, confidence or CWE never feeds a metric.

Every metric carries a basis:
  - `proof:<fact>`   the leg recorded the fact (a phrase of its own result template, its
                     name, or the proof's principal);
  - `class default`  the class's value when no proof fact decides it;
  - `assumed`        the value a fact would decide is unknown (e.g. the proof's
                     principal is the unnamed capture), so the class default stands in.

Two vectors (Requirement 3): a confirmed finding gets the proof vector (`kind: proof`), a
candidate the class-default vector (`kind: if_confirmed`). C, I and A of a proof vector
are the class default capped by what the leg proved: a bare confirmation proves the
class's `base` triad; an impact fact recorded by the leg raises it, never above the class
default. So one other-owner record read is C:L, and only many records or a sensitive
field class earns C:H (Strix's rule that C:H means broad or systemic read, not one record).

A class with no profile gets no vector (`cvss: null`) with a reason, like cwe_ids.UNMAPPED.
An umbrella class (auth, api_security, business_logic) gets a profile only when the leg's
recorded fact names what it proved (e.g. username enumeration). Report metadata only:
verdicts, in-run severity, dedup keys, budgets and ordering never read this module.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from harness import cvss as _cvss
from harness.categories import finding_class

_RANK = {"N": 0, "L": 1, "H": 2}
CLASS_DEFAULT = "class default"
ASSUMED = "assumed"


@dataclass(frozen=True)
class Profile:
    """One class's CVSS profile. `c/i/a` is the class default (the "if confirmed" impact);
    `base` the impact a bare confirmation proves without a recorded impact fact."""
    c: str
    i: str
    a: str
    base: tuple[str, str, str]
    ui: str = "N"
    s: str = "U"
    pr: str = "N"          # PR when the proof's principal does not decide it
    ac: str = "L"
    ac_basis: str = CLASS_DEFAULT
    # False: the leg forges or needs no principal (a forged token stands in for any one),
    # so the proof's principal does not set PR.
    pr_from_principal: bool = True
    pr_basis: str = ""     # the PR basis when pr_from_principal is False
    note: str = ""


@dataclass(frozen=True)
class Fact:
    """A proof fact: `pattern` is matched against the leg's observed result (re.search,
    case-sensitive: the leg's own template wording), `validators` against its name. A fact
    may raise C/I/A (never above the class default), set S, AC or UI, and mark an impact."""
    name: str
    label: str
    pattern: str = ""
    validators: tuple[str, ...] = ()
    c: str = ""
    i: str = ""
    a: str = ""
    s: str = ""
    ac: str = ""
    ui: str = ""
    impact: bool = False
    min_count: int = 0     # with a (\d+) group in pattern: the count must reach it


def _p(c, i, a, base, **kw) -> Profile:
    return Profile(c, i, a, tuple(base), **kw)


_OAUTH_AC = "class default: the attacker must get hold of a victim's authorization code"
_RESET_AC = "class default: the attacker must get hold of a victim's reset token"
_OAUTH_PR = f"{CLASS_DEFAULT}: the attacker needs no account of the application"
_HHH = ("H", "H", "H")
_LLN = ("L", "L", "N")
_LNN = ("L", "N", "N")
_NLN = ("N", "L", "N")
_LLL = ("L", "L", "L")

# class -> profile. Every class categories.py and cwe_ids name is here or in UNMAPPED,
# plus the classes the parallel batches add (query_language_injection, ldap_injection,
# xpath_injection, account_identity_confusion). test_cvss_profiles enforces it.
PROFILES: dict[str, Profile] = {
    # -- code execution / injection ----------------------------------------------------
    "sqli": _p("H", "H", "H", _LLN, note="data read only with a recorded query-output fact"),
    "nosql": _p("H", "L", "N", _LNN),
    "query_language_injection": _p("H", "L", "N", _LNN),
    "ldap_injection": _p("H", "L", "N", _LNN),
    "xpath_injection": _p("H", "N", "N", _LNN),
    "command_injection": _p("H", "H", "H", _LLL),
    "deserialization": _p("H", "H", "H", _LLL),
    "ssti": _p("H", "H", "H", _LLN),
    "code_eval": _p("H", "H", "H", _LLN),
    "argument_injection": _p("H", "H", "L", _LLN,
                             note="a version text or a call proves the option, not what other options allow"),
    "page_directive_injection": _p("H", "L", "N", _LLN,
                                   note="a date or an include of our own proves the directive, not a file or command"),
    "jndi_injection": _p("H", "H", "H", _LLN,
                         note="a lookup callback proves reachability, not code execution"),
    "prototype_pollution": _p("L", "L", "L", _NLN),
    "header_injection": _p("L", "L", "N", _NLN, ui="R"),
    "xxe": _p("H", "N", "L", _LNN),
    "path_traversal": _p("H", "N", "N", _LNN),
    "ssrf": _p("H", "L", "N", _LNN),
    "file_upload": _p("H", "H", "H", _NLN),
    "http_request_smuggling": _p("H", "H", "N", _LLN, ac="H",
                                 ac_basis="class default: desync needs a shared connection "
                                          "with other users' requests"),
    "h2_downgrade_smuggling": _p("L", "L", "N", _LLN, ac="H",
                                 ac_basis="class default: whether other users share the connection was not tried"),
    "ignored_length_smuggling": _p("L", "L", "N", _LLN, ac="H",
                                   ac_basis="class default: whether other users share the connection was not tried"),
    "request_capture": _p("H", "H", "N", _LLN, ac="H",
                          ac_basis="class default: the other request must come right after ours"),
    "web_cache_poisoning": _p("L", "L", "N", _NLN),
    # -- browser context ---------------------------------------------------------------
    "xss": _p("L", "L", "N", _LLN, ui="R", s="C",
              note="stored XSS keeps UI:R: a victim must load the page"),
    "dom_xss": _p("L", "L", "N", _LLN, ui="R", s="C"),
    "csrf": _p("N", "L", "N", _NLN, ui="R"),
    # browser_messages: the base is a page that answers any origin with the user's data; a
    # message that ran script records message_script_executed.
    "web_messaging": _p("L", "L", "N", _LNN, ui="R"),
    "client_request_path": _p("N", "L", "N", _NLN, ui="R"),
    # client_injection: what is shown is the page computing, being polluted or taking our element,
    # not script of ours that ran.
    "client_template_injection": _p("L", "L", "N", _NLN, ui="R"),
    "client_prototype_pollution": _p("N", "L", "N", _NLN, ui="R"),
    "dom_clobbering": _p("N", "L", "N", _NLN, ui="R"),
    "html_injection": _p("N", "L", "N", _NLN, ui="R"),
    # browser_isolation: one click acts as the user; any site reads the user's data; a yes or no.
    "framed_action": _p("N", "L", "N", _NLN, ui="R"),
    "script_inclusion": _p("L", "N", "N", _LNN, ui="R"),
    "cross_site_leak": _p("L", "N", "N", _LNN, ui="R"),
    # browser_storage: another hole (a script on the page) or the same machine comes first in each.
    "stored_credential": _p("L", "L", "N", _LLN, ui="R", ac="H"),
    "credential_kept_after_logout": _p("L", "L", "N", _LLN, ui="R", ac="H"),
    "cached_account_page": _p("L", "N", "N", _LNN, ui="R", ac="H"),
    "script_policy_gap": _p("N", "L", "N", _NLN, ui="R"),
    "service_worker_script": _p("L", "L", "N", _LLN, ui="R"),
    "open_redirect": _p("L", "L", "N", _NLN, ui="R"),
    "cors": _p("H", "N", "N", _LNN, ui="R"),
    "websocket": _p("H", "L", "N", _LNN, ui="R"),
    "csp": _p("N", "L", "N", _NLN, ui="R", note="missing CSP and clickjacking"),
    "subdomain_takeover": _p("L", "L", "N", _LLN, ui="R", s="C"),
    # -- access control ----------------------------------------------------------------
    "idor": _p("H", "H", "N", _LNN, pr="L"),
    "bfla": _p("H", "H", "N", _LNN, pr="L"),
    # authz-reads: the back end reads the caller's identity from a request header. A swap
    # with the caller's own credential reads one other account (base L/N/N); the
    # no-credential form is an authentication bypass (a recorded fact raises it).
    "header_identity_trust": _p("H", "H", "N", _LNN, pr="L"),
    # The attacker registers its own variant account: no prior privilege, whichever run
    # identity the proof names (that identity is the victim, not the attacker).
    "account_identity_confusion": _p("H", "H", "N", _LLN, pr_from_principal=False,
                                     pr_basis=f"{CLASS_DEFAULT}: the attacker registers its "
                                              f"own account; no prior privilege"),
    # workflow_misuse: a declared step skipped, repeated or done by another principal and
    # the operator's end state (or counter) read back. One object's state, so I:L by
    # default proof; I:H only as the "if confirmed" default (money or approval flows).
    "workflow_circumvention": _p("L", "H", "N", _NLN, pr="L"),
    # service_exposure: one read without a login is proven; what the service holds, and that the same
    # port takes writes, is the "if confirmed" default. leaked_key: the key works; its data was not read.
    "service_exposure": _p("H", "H", "H", _LNN, pr="N"),
    "leaked_key": _p("H", "N", "N", _LNN, pr="N"),
    # P31. A planted word of the instructions was read; a harmless word was written into an answer; one object, or one call to
    # our listener; a list of tools. What the tools behind them can do is the "if confirmed" default.
    "system_prompt_leak": _p("L", "N", "N", _LNN, pr="N"),
    "document_instruction": _p("L", "L", "N", _NLN, ui="R"),
    "assistant_tool_call": _p("H", "N", "N", _LNN),
    "mcp_exposure": _p("L", "L", "N", _LNN, pr="N"),
    # platform_packs: a debug page, console or description read as a visitor.
    "platform_exposure": _p("L", "N", "N", _LNN, pr="N"),
    # public_backends: a visitor reads one test identity's private row or file (C:L proven);
    # C:H is the "if confirmed" default, since a missing rule opens every row alike.
    "public_backend_exposure": _p("H", "N", "N", _LNN, pr="N"),
    # type_confusion, repeated_parameters: one record of another account read, or one check
    # passed, by an account of the application (PR:L).
    "type_confusion": _p("H", "L", "N", _LNN, pr="L"),
    "repeated_parameter": _p("H", "N", "N", _LNN, pr="L"),
    # optimistic_lock: a stale-version write accepted on one object the run identity may
    # write (PR:L). One object's state is overwritten (I:L, also the class default); AC:H
    # because a lost update needs another writer's edit to interleave with the attacker's.
    "lost_update": _p("N", "L", "N", _NLN, pr="L", ac="H",
                      ac_basis="class default: a lost update needs another writer's edit "
                               "between the read and the stale write"),
    # -- authentication and session ---------------------------------------------------
    "jwt": _p("H", "H", "N", _LLN, pr_from_principal=False),
    "saml_signature_bypass": _p("H", "H", "N", _LLN, pr_from_principal=False),
    "session_fixation": _p("H", "H", "N", _LLN, ui="R"),
    # Owner answer 5 (2026-12-02): low. The attacker must first read the URL from a log,
    # a Referer header or a shared link (AC:H) that a victim's browsing produced (UI:R).
    "session_id_in_url": _p("L", "N", "N", _LNN, ac="H", ui="R",
                            ac_basis="class default: the attacker must obtain the URL from a "
                                     "log, a Referer header or a shared link"),
    "session_timeout": _p("L", "L", "N", _LLN, ac="H",
                          ac_basis="class default: the attacker must already hold the "
                                   "victim's session token"),
    "session_expiry": _p("L", "L", "N", _LLN, ac="H",
                         ac_basis="class default: the attacker must already hold the "
                                  "victim's session token"),
    "session_after_password_change": _p("L", "L", "N", _LLN, ac="H",
                                        ac_basis="class default: the attacker must already "
                                                 "hold the victim's old token"),
    # race-unique-otc: one_time_credential. The proof is an authenticated session of the
    # run's own account; the attacker must already hold its first factor and a used code,
    # or a refresh token the victim has since rotated.
    "otp_reuse": _p("H", "H", "N", _LLN, ac="H",
                    ac_basis="class default: the attacker must hold the first factor and a "
                             "code the victim already used"),
    "refresh_token_reuse": _p("L", "L", "N", _LLN, ac="H",
                              ac_basis="class default: the attacker must already hold a "
                                       "refresh token the victim has rotated"),
    # validators.session_identity: proven on accounts and objects of the run.
    "session_puzzling": _p("H", "H", "N", _LLN),
    "parallel_sessions": _p("L", "N", "N", _LNN, pr="L"),
    "computable_identifier": _p("L", "N", "N", _LNN, pr="L"),
    "lookalike_account": _p("N", "L", "N", _NLN, ui="R"),
    "captcha_bypass": _p("N", "L", "N", _NLN),
    "passkey_bypass": _p("H", "H", "N", _LLN),
    # validators.password_checks: signs in as a listed account, whose rights are not looked at.
    "default_credentials": _p("H", "H", "N", _LLN),
    "guessable_password": _p("H", "H", "N", _LLN),
    # oauth_flow: proven on the run's own account. A code sent elsewhere or linked needs the victim to
    # open a link (UI:R); the token address's flaws need a code the attacker got hold of (AC:H).
    "oauth_redirect_address": _p("H", "H", "N", _LNN, ui="R", pr_from_principal=False, pr_basis=_OAUTH_PR),
    "oauth_pkce_bypass": _p("H", "H", "N", _LLN, ac="H", ac_basis=_OAUTH_AC, pr_from_principal=False, pr_basis=_OAUTH_PR),
    "oauth_code_replay": _p("H", "H", "N", _LLN, ac="H", ac_basis=_OAUTH_AC, pr_from_principal=False, pr_basis=_OAUTH_PR),
    "oauth_code_binding": _p("H", "H", "N", _LLN, ac="H", ac_basis=_OAUTH_AC, pr_from_principal=False, pr_basis=_OAUTH_PR),
    "oauth_account_link": _p("H", "H", "N", _LLN, ui="R", pr="L"),
    "oauth_scope_upgrade": _p("H", "L", "N", _LNN, pr="L"),
    # reset_flow: proven on the run's own accounts. The poisoned link needs the victim to open it (UI:R); a used
    # or old token has to be got hold of (AC:H); a token of one's own needs an account (PR:L).
    "reset_link_poisoning": _p("H", "H", "N", _LLN, ui="R", pr_from_principal=False, pr_basis=_OAUTH_PR),
    "reset_token_reuse": _p("H", "H", "N", _LLN, ac="H", ac_basis=_RESET_AC, pr_from_principal=False, pr_basis=_OAUTH_PR),
    "reset_account_swap": _p("H", "H", "N", _LLN, pr="L"),
    "reset_without_token": _p("H", "H", "N", _LLN, pr_from_principal=False, pr_basis=_OAUTH_PR),
    "reset_token_outlives_change": _p("H", "H", "N", _LLN, ac="H", ac_basis=_RESET_AC, pr_from_principal=False, pr_basis=_OAUTH_PR),
    # P14. A formula needs somebody to open the file and to agree to its content (UI:R, AC:H).
    "mail_header_injection": _p("L", "L", "N", _NLN,
                                note="a header of our own proves the line break, not a mail to a stranger"),
    "mail_command_injection": _p("L", "L", "N", _LNN, pr="L",
                                 note="commands that read proved it; the others run with the session's own mailbox rights"),
    "formula_injection": _p("L", "L", "N", _NLN, ui="R", ac="H", ac_basis="class default: a spreadsheet asks before it runs one", pr="L"),
    "padding_oracle": _p("H", "L", "N", _LNN, ac="H", ac_basis="class default: many requests, and a value somebody wants to read"),
    "pseudo_header_bypass": _p("H", "N", "N", _LNN, pr="L"),
    "parser_disagreement": _p("H", "N", "N", _LNN, pr="L"),
    "weak_cipher": _p("H", "L", "N", _LNN, ac="H", ac_basis="class default: what a value gives away depends on its text"),
    "format_string": _p("L", "L", "N", _LNN, note="a chosen width proves the directive, not what else can be read"),
    # P27, validators.upload_depth.
    "two_kind_upload": _p("L", "L", "N", _LLN, ui="R", s="C"),
    "active_upload": _p("H", "H", "H", _LLN, pr="L", note="a harmless sum proved it; the same way runs any program"),
    "file_tool_fetch": _p("L", "N", "N", _LNN, pr="L", note="a call to our own listener proved it, not what else can be reached"),
    # P24, validators.ssrf.
    "cloud_metadata_read": _p("H", "N", "N", ("H", "N", "N"), note="a harmless field proved it; the same service hands out the machine's credentials"),
    "internal_service_reach": _p("L", "L", "N", _LNN, note="a page or greeting proved it, not what the service lets do"),
    "fetch_protocol_reach": _p("H", "N", "N", _LNN, note="one harmless file or our own port proved it"),
    "fetch_filter_bypass": _p("L", "N", "N", _LNN, note="the target's own front page proved it"),
    # P25, validators.message_checks.
    "soap_action_mismatch": _p("H", "N", "N", _LNN, pr="L", note="an operation that only reads proved it; one that writes was not tried"),
    "xml_value_injection": _p("N", "L", "N", _NLN, pr="L", note="a free text field of the same record proved it, not one that carries rights"),
    "stream_event_injection": _p("N", "L", "N", _NLN, ui="R", note="an event with random words proved it; what a page does with one of its own types was not tried"),
    "remote_file_inclusion": _p("H", "H", "H", _LLN, note="a harmless sum proved it; the same way runs any program"),
    "photo_location": _p("L", "N", "N", _LNN, ac="H", ac_basis="class default: the reader needs the address of somebody's picture"),
    "upload_server_settings": _p("H", "H", "N", _NLN,
                                 note="a changed type proves that the file is followed; making another file run was not tried"),
    "archive_path_traversal": _p("N", "H", "L", _NLN,
                                 note="a new file one level up proves it; that an existing one is replaced was not tried"),
    "upload_race": _p("L", "L", "N", _NLN, ac="H", ac_basis="class default: the file is there for a moment only"),
    "reset_token": _p("H", "H", "N", _LLN),
    "rate_limit": _p("L", "L", "N", _LLN),
    "race_condition": _p("N", "H", "N", _NLN, pr="L", ac="H",
                         ac_basis="class default: a race leg needs a timing window"),
    "toctou": _p("H", "H", "N", _NLN, pr="L", ac="H",
                 ac_basis="class default: a race leg needs a timing window"),
    # -- exposure and configuration ----------------------------------------------------
    "info_disclosure": _p("L", "N", "N", _LNN),
    "graphql": _p("L", "N", "N", _LNN, note="schema introspection or a readable credential field"),
    "metrics_exposure": _p("L", "N", "N", _LNN),
    "missing_headers": _p("N", "L", "N", _NLN, ui="R"),
    "crypto": _p("L", "N", "N", _LNN, ac="H",
                 ac_basis="class default: exploiting TLS or cookie-flag gaps needs a network "
                          "position the attacker cannot set"),
    "insecure_transport": _p("L", "L", "N", _LLN, ac="H",
                             ac_basis="class default: reading cleartext needs a network "
                                      "position the attacker cannot set"),
}

# class -> why it has no CVSS vector. Never a guess.
UNMAPPED: dict[str, str] = {
    "auth": "umbrella (login, MFA, enumeration, password policy); a vector only when the "
            "leg's recorded fact names what it proved",
    "api_security": "umbrella (mass assignment, data exposure, unbounded consumption); a "
                    "vector only when the leg's recorded fact names what it proved",
    "business_logic": "umbrella: workflow and rule tampering; a vector only when the leg's "
                      "recorded fact names what it proved",
    "business_logic_enhanced": "umbrella, as business_logic",
    "misconfig": "umbrella: security misconfiguration spans many weaknesses",
    "oauth": "umbrella: redirect_uri, state and token-handling flaws",
    "insecure_setting": "umbrella: each rule of the setting audits has its own severity",
    "ai_llm": "spans prompt injection and insecure output handling",
    "anomaly": "an unexplained behaviour, not a named weakness",
    "recon": "attack-surface mapping, not a weakness",
    "supply_chain": "the component's own advisory carries its vector; the harness does not "
                    "derive one",
}
assert not set(PROFILES) & set(UNMAPPED), "a class is both profiled and unmapped"

# An umbrella class's profile, chosen by a recorded fact (first match wins).
_FACT_PROFILES: dict[str, Profile] = {
    "mfa_bypass": _p("H", "H", "N", ("H", "H", "N")),
    "privilege_escalation": _p("H", "H", "N", ("H", "H", "N"), pr="L"),
    "sensitive_field": _p("H", "N", "N", ("H", "N", "N")),
    "username_enumeration": _p("L", "N", "N", _LNN),
    "weak_password_policy": _p("L", "L", "N", _LLN),
    "client_trust": _p("N", "L", "N", _NLN, pr="L"),
}

# Proof facts: what each confirming leg's result template says it proved. Patterns are the
# legs' own wording (validators/*.py); a leg that records no such phrase proves its
# class's `base` triad only.
FACTS: tuple[Fact, ...] = (
    Fact("os_command_executed", "an OS command ran", r"^OS command injection confirmed",
         c="H", i="H", a="H", impact=True),
    Fact("code_executed", "deserialized code ran", r"^Insecure deserialization RCE confirmed",
         c="H", i="H", a="H", impact=True),
    Fact("template_evaluated", "a template expression was evaluated server-side",
         r"^(?:Stored )?SSTI confirmed", c="H", i="H", a="H", impact=True),
    Fact("code_evaluated", "an expression was evaluated by the application's own language",
         r"^Server-side code evaluation in the ", c="H", i="H", a="H", impact=True),
    Fact("objects_built", "the server builds objects from the user's bytes (no code execution shown)",
         r"^Unsafe deserialization confirmed: the server builds objects", c="L", i="L"),
    Fact("jndi_lookup", "a JNDI lookup reached the collaborator (no code execution shown)",
         r"^JNDI lookup injection \S+ confirmed", c="L", i="L"),
    Fact("sql_query_output", "the injected query's output came back as data",
         r"a fresh marker in UNION column \d+ of \d+ came back as a column value",
         c="H", impact=True),
    # Owner answer 2026-12-02 (q38): a proven boolean differential (held control: the
    # false predicate) is an impact fact -- blind extraction is possible -- so C:H.
    Fact("sql_boolean_differential", "a boolean differential (blind extraction is possible)",
         r"^Boolean-differential probe confirmed SQL injection", c="H", i="L", impact=True),
    # Owner answer 2026-12-24 (14): the same proof on an LDAP or XPath query (each leg's held
    # controls: the false members, and the matrix leg's syntax-inert twin).
    Fact("query_boolean_differential", "an LDAP or XPath true/false differential (blind "
         "extraction is possible)",
         r"^(?:(?:LDAP filter|XPath) injection in the .*? conditions .*? \(false\) are evaluated"
         r"|(?:Ldap|Xpath) injection \(CWE-\d+, .*? the paired always-false value)",
         c="H", impact=True),
    Fact("arbitrary_file_read", "an arbitrary server file was read",
         r"^(?:Path traversal confirmed: .* read an arbitrary file|XXE confirmed \(in-band\))",
         c="H", impact=True),
    Fact("xxe_external_fetch", "the XML parser fetched an external URL",
         r"^XXE confirmed: the XML parser resolved an external entity and fetched", c="L"),
    Fact("ssrf_other_host", "the server fetched a URL on another host",
         r"^SSRF confirmed: the server fetched an attacker-controlled URL", c="L", s="C"),
    Fact("records_read", "many other-owner records were read",
         r"\b(\d+) (?:other-owner |foreign |distinct )?(?:records|objects) (?:read|returned)\b",
         c="H", impact=True, min_count=10),
    Fact("sensitive_field", "a credential field was exposed",
         r"returns \d+ unmasked credential field", c="H", impact=True),
    Fact("object_read_crossing", "one other-owner record read",
         r"^(?:IDOR confirmed: changing the .* returned another account's protected object"
         r"|Cross-identity \()", c="L"),
    Fact("object_write_crossing", "one other-owner object written",
         r"^Broken object-level write authorization", i="L"),
    Fact("function_crossing", "a non-privileged identity reached an admin function",
         r"^Broken function-level authorization: non-privileged identity", c="L"),
    Fact("privilege_escalation", "the account's privilege fields changed",
         r"^(?:Mass-assignment / privilege escalation confirmed|TOCTOU privilege escalation)",
         c="H", i="H", impact=True),
    Fact("signature_not_verified", "a forged or unsigned credential was accepted",
         r"^JWT signature not verified", validators=("saml_signature",),
         c="H", i="H", impact=True),
    Fact("mfa_bypass", "the second factor was skipped",
         r"^Two-factor authentication bypass confirmed", c="H", i="H", impact=True),
    Fact("username_enumeration", "account existence only", r"^Username enumeration confirmed",
         c="L"),
    Fact("weak_password_policy", "a weak password was accepted",
         r"^Weak password policy confirmed", c="L", i="L"),
    Fact("session_fixation", "a pre-login session survived login and authenticates",
         r"^Session fixation confirmed", c="H", i="H", impact=True),
    Fact("session_never_expires", "a session token never expires",
         r"^Session token never expires", c="L", i="L"),
    Fact("no_attempt_limit", "no lockout on repeated guesses",
         r"^No (?:lockout or rate limit on failed logins|limit on reset-answer guessing)",
         c="L", i="L"),
    # race-unique-otc: the uniqueness race's listing read-back (one object's integrity) and
    # the one-time credential confirmations (an authenticated session each; base triad).
    Fact("duplicate_unique_value", "two objects with one unique value were listed",
         r"^Uniqueness race confirmed: \d+ concurrent creates", i="L"),
    Fact("otp_code_reused", "one TOTP code authenticated more than one session",
         r"^One-time code reuse confirmed:", c="L", i="L"),
    Fact("refresh_token_reused", "a rotated (or concurrently presented) refresh token minted "
         "working access", r"^Refresh token reuse confirmed:", c="L", i="L"),
    Fact("race_state_readback", "a concurrent write was read back",
         r"^(?:Race condition confirmed by state read-back|Concurrent email changes crossed)",
         i="L"),
    Fact("stored_xss", "the payload was stored and ran on an independent read",
         r"^Stored XSS confirmed", c="L", i="L"),
    Fact("script_executed", "the payload ran in a real browser",
         validators=("browser_xss", "dom_xss"), c="L", i="L"),
    Fact("message_script_executed", "a message from another origin ran script in the page",
         r"^Web message from another origin ran script", c="L", i="L", s="C", ui="R"),
    Fact("active_upload", "an uploaded file is served as active content",
         r"^File upload bypass confirmed: \.html file stored and served as an active",
         c="L", i="L", s="C", ui="R"),
    Fact("csrf_browser_poc", "a cross-site browser PoC changed state",
         r"^A real cross-site browser PoC delivered", i="L"),
    Fact("redirect_controlled", "the redirect target is attacker-controlled",
         r"^Open redirect confirmed", c="L", i="L"),
    Fact("redirect_token_leak", "a token leaked through the redirect",
         r"\b(?:token|credential) (?:leaked|was leaked|leaks) (?:through|via|in) the redirect"),
    Fact("self_xss", "only the victim's own input carries the payload", r"\bself-XSS\b"),
    Fact("client_trust", "the server trusted a client-side control",
         r"^Excessive trust in client-side controls confirmed", i="L"),
    # query_injection_validator: added records authz.owners declares to another owner.
    Fact("query_other_owner_records", "many other-owner records came back from the injected query",
         r"\b(\d+) of the added records are declared to another owner",
         c="H", impact=True, min_count=10),
    # identity_drift_validator: condition (i) or (iii) -- the variant's own password reaches
    # the original account. (ii) alone (the original login stops selecting it) is the base.
    Fact("account_takeover", "a self-registered variant address reached the original account",
         r"^Account identity confusion \(CWE-(?:289|178)\).*?(?:the variant address with its new "
         r"password logs in as the original principal|the original address with the variant's "
         r"new password selects the original principal)", c="H", i="H", impact=True),
    # authz_reads_validator: the result templates of its three checks.
    Fact("header_identity_swap", "one other account answered through an identity header",
         r"^Header identity trust confirmed \(CWE-290\): the ", c="L"),
    Fact("header_auth_bypass", "an identity header alone authenticated as another account",
         r"^Header identity trust confirmed \(CWE-290\), authentication bypass by header",
         c="H", i="H", impact=True),
    Fact("header_any_account", "any account id in the header was accepted",
         r"a made-up id of the same shape also answered as some other account",
         c="H", impact=True),
    Fact("owner_filter_crossing", "other-owner records listed through an owner filter",
         r"^IDOR confirmed \(hidden owner filter\)", c="L"),
    Fact("expansion_crossing", "another account's record nested through an expansion parameter",
         r"^IDOR confirmed \(expansion parameter\)", c="L"),
    # graphql_authz_validator: one other account's object read per check (class idor).
    Fact("graphql_replay_crossing", "another identity read the owner's GraphQL object",
         r"^IDOR confirmed \(GraphQL cross-identity replay\)", c="L"),
    Fact("graphql_id_swap_crossing", "another account's object read through a GraphQL id",
         r"^IDOR confirmed \(GraphQL id swap\)", c="L"),
    Fact("graphql_alias_crossing", "another account's object read through a GraphQL alias",
         r"^IDOR confirmed \(GraphQL alias batch\)", c="L"),
    Fact("graphql_function_field", "a lower-privilege identity read an admin-only GraphQL field",
         r"^BFLA confirmed \(GraphQL function-level field\)", c="L"),
    # workflow_misuse_validator: which variant reached the end state (labels only; one
    # object's state each, so none raises the impact above the base N/L/N).
    Fact("workflow_step_skipped", "a declared prerequisite step was skipped and the end "
         "state still reached",
         r"^Workflow circumvention confirmed: skipping the prerequisite step", i="L"),
    # Owner answers 2026-12-02 (q13) and 2026-12-24 (1, 2): the misuse block declares what the
    # misused step is (`impact: {<step>: payment|refund|privilege}`) and the leg adds that
    # clause to the confirmation: C:L/I:H, 7.1 with PR:L.
    Fact("workflow_declared_impact", "the misused step is one the operator declares a "
         "payment, a refund or a privilege change",
         r"^Workflow circumvention confirmed: .*? The operator declares the "
         r"(?:skipped|repeated|switched) step '[^']+' a (?:payment|refund|privilege change)\b",
         c="L", i="H", impact=True),
    Fact("workflow_step_repeated", "a declared once-only step took effect twice",
         r"^Workflow circumvention confirmed: the once-only step", i="L"),
    Fact("workflow_principal_switched", "another principal performed a declared owner-bound "
         "step", r"^Workflow circumvention confirmed: another principal", i="L"),
    # optimistic_lock_validator: which version token the stale write carried (labels only;
    # one object's state each, so none raises the impact above the base N/L/N).
    Fact("stale_etag_accepted", "a write with a superseded ETag in If-Match was accepted "
         "and stored", r"^Lost update \(CWE-362\) confirmed at .*?: a write carrying the "
         r"stale ETag in If-Match was accepted", i="L"),
    Fact("stale_version_field_accepted", "a write with a superseded version field was "
         "accepted and stored", r"^Lost update \(CWE-362\) confirmed at .*?: a write carrying "
         r"the stale version field", i="L"),
    Fact("required_token_omitted", "a write with no version token was accepted where the "
         "operator declared the token required", r"^Lost update \(CWE-362\) confirmed at "
         r".*?: the version token is declared required", i="L"),
    Fact("verbose_error", "a verbose error was shown", r"^Verbose error/debug info confirmed",
         c="L"),
)
_FACT_BY_NAME = {f.name: f for f in FACTS}
_COMPILED = {f.name: re.compile(f.pattern) for f in FACTS if f.pattern}

# Access-control classes: their legs refuse a crossing unless the anonymous control was
# denied, so a confirmation proves an identity was needed (PR:L at least).
_ANON_CONTROL_CLASSES = frozenset({"idor", "bfla"})
_READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS", ""})
_PRIVILEGED_TRUST = 3   # principals.TRUST_BY_ROLE: manager / admin / administrator


@dataclass
class Derived:
    """A finding's CVSS: the vector (None when the class has no profile), the per-metric
    basis, the recorded facts, and why there is no vector when there is none."""
    kind: str                       # "proof" | "if_confirmed"
    cls: str
    vector: _cvss.Vector | None = None
    basis: dict[str, str] = field(default_factory=dict)
    facts: tuple[str, ...] = ()
    impact_facts: tuple[str, ...] = ()
    reason: str = ""

    @property
    def score(self) -> float | None:
        return self.vector.score if self.vector else None

    @property
    def band(self) -> str | None:
        return self.vector.band if self.vector else None

    def as_dict(self) -> dict | None:
        if self.vector is None:
            return None
        return {"version": _cvss.VERSION, "kind": self.kind, "vector": self.vector.string,
                "score": self.vector.score, "band": self.vector.band,
                "basis": dict(self.basis), "facts": list(self.facts)}


def fact_label(name: str) -> str:
    fact = _FACT_BY_NAME.get(name)
    return fact.label if fact else name


# Owner answer 2026-12-02 (q42): the facts a leg's structured `impact_facts` decide
# (ValidationResult.impact_facts, persisted as the row's `proof_impact_facts`). When the
# row carries a dict, these come from it alone and their wording is not read; every
# other fact (labels, crossings, caps) still comes from the wording.
STRUCTURED_FACTS = frozenset({
    "os_command_executed", "code_executed", "code_evaluated", "template_evaluated", "sql_query_output",
    "sql_boolean_differential", "query_boolean_differential", "arbitrary_file_read", "records_read",
    "query_other_owner_records", "sensitive_field", "redirect_token_leak"})
_MANY_RECORDS = 10   # records_read / query_other_owner_records: min_count


def structured_facts(impact: dict, *, validator: str = "", cls: str = "") -> tuple[str, ...]:
    """The FACTS names a leg's structured impact facts stand for. The key names what was
    proved; the leg (or class) names which template fact it is, so the facts equal the
    ones the leg's own wording gives (test_impact_facts pins it)."""
    leg = f"{validator} {cls}"
    found = []
    if impact.get("code_execution") is True:
        found.append("code_executed" if "deserializ" in leg else "code_evaluated" if "code_eval" in leg else
                     "template_evaluated" if "ssti" in leg else "os_command_executed")
    if impact.get("data_read") is True:
        found.append("sql_query_output" if ("sqlmap" in leg or "sqli" in leg)
                     else "arbitrary_file_read")
    if impact.get("boolean_differential") is True:
        found.append("query_boolean_differential" if ("ldap" in leg or "xpath" in leg)
                     else "sql_boolean_differential")
    records = impact.get("records")
    if isinstance(records, int) and not isinstance(records, bool) and records >= _MANY_RECORDS:
        found.append("query_other_owner_records" if "query_injection" in leg
                     else "records_read")
    if impact.get("field_classes"):
        found.append("sensitive_field")
    if impact.get("token_leak") is True:
        found.append("redirect_token_leak")
    return tuple(found)


def proof_facts(row: dict) -> tuple[str, ...]:
    """The facts the confirming leg recorded for `row`: its structured impact facts
    (`proof_impact_facts`) first, then its result template phrases
    (`proof_observed_result`) and its name (`validator`). Never the model's text."""
    observed = row.get("proof_observed_result") or ""
    validator = row.get("validator") or ""
    impact = row.get("proof_impact_facts")
    structured = (structured_facts(impact, validator=validator, cls=harness_class(row))
                  if isinstance(impact, dict) else None)
    found = []
    for fact in FACTS:
        if structured is not None and fact.name in STRUCTURED_FACTS:
            if fact.name in structured:
                found.append(fact.name)
            continue
        hit = validator in fact.validators if fact.validators and validator else False
        if not hit and fact.name in _COMPILED and observed:
            match = _COMPILED[fact.name].search(observed)
            if match and fact.min_count:
                hit = int(match.group(1)) >= fact.min_count
            else:
                hit = bool(match)
        if hit:
            found.append(fact.name)
    return tuple(found)


def harness_class(row: dict) -> str:
    """The harness's class reading of a finding row (categories.finding_class)."""
    return finding_class(row.get("vulnerability_class"))


def profile_for(cls: str, facts=()) -> Profile | None:
    profile = PROFILES.get(cls)
    if profile is None and cls in UNMAPPED:
        profile = next((_FACT_PROFILES[f] for f in facts if f in _FACT_PROFILES), None)
    return profile


def _role_of(principal: str) -> str:
    """The role prefix of a harness principal id ("admin#1a2b3c4d", role_crawl's
    RoleSession.principal_id), else ""."""
    return principal.split("#", 1)[0].lower() if "#" in principal else ""


def _is_privileged(principal: str, privileged: frozenset) -> str:
    """Why `principal` is privileged ("" when it is not): named in the configuration's
    privileged principals (reporting.privileged_principals, or an identity whose stored
    role is privileged -- options_from_config), or a harness id with a privileged role."""
    if principal in privileged:
        return "configured privileged"
    from harness.principals import TRUST_BY_ROLE
    role = _role_of(principal)
    if role and TRUST_BY_ROLE.get(role, 1) >= _PRIVILEGED_TRUST:
        return f"role {role}"
    return ""


def _pr(row: dict, cls: str, profile: Profile, facts, privileged: frozenset) -> tuple[str, str]:
    if not profile.pr_from_principal:
        return profile.pr, profile.pr_basis or f"{CLASS_DEFAULT}: the leg forged the credential"
    principal = (row.get("principal_id") or "").strip()
    why = _is_privileged(principal, privileged) if principal else ""
    if why:
        return "H", f"proof:principal {principal} is privileged ({why})"
    if principal == "anonymous":
        return "N", "proof:principal anonymous"
    if principal and principal != "captured":
        return "L", f"proof:principal {principal} is a run identity"
    if cls in _ANON_CONTROL_CLASSES:
        return "L", "proof:the anonymous control was denied"
    return profile.pr, ASSUMED


def derive(row: dict, *, confirmed: bool, privileged: frozenset = frozenset()) -> Derived:
    """The CVSS of one finding row. `confirmed` (proof-bound, harness-decided) selects the
    proof vector; otherwise the class-default "if confirmed" vector."""
    cls = harness_class(row)
    facts = proof_facts(row) if confirmed else ()
    profile = profile_for(cls, facts)
    kind = "proof" if confirmed else "if_confirmed"
    if profile is None:
        reason = UNMAPPED.get(cls, f"no CVSS profile for class {cls!r}")
        return Derived(kind, cls, None, {}, facts, (), reason)
    if not confirmed:
        vector = _cvss.Vector(AV="N", AC=profile.ac, PR=profile.pr, UI=profile.ui, S=profile.s,
                              C=profile.c, I=profile.i, A=profile.a)
        return Derived(kind, cls, vector, {m: CLASS_DEFAULT for m in _cvss.METRICS})
    basis = {"AV": CLASS_DEFAULT}
    ac, basis["AC"] = profile.ac, profile.ac_basis
    pr, basis["PR"] = _pr(row, cls, profile, facts, privileged)
    ui, basis["UI"] = profile.ui, CLASS_DEFAULT
    scope, basis["S"] = profile.s, CLASS_DEFAULT
    impact = dict(zip("CIA", profile.base))
    for metric in "CIA":
        basis[metric] = "proof:confirmed (no impact fact recorded)"
    default = {"C": profile.c, "I": profile.i, "A": profile.a}
    for name in facts:
        fact = _FACT_BY_NAME[name]
        if fact.ac:
            ac, basis["AC"] = fact.ac, f"proof:{name}"
        if fact.ui:
            ui, basis["UI"] = fact.ui, f"proof:{name}"
        if fact.s:
            scope, basis["S"] = fact.s, f"proof:{name}"
        for metric in "CIA":
            value = getattr(fact, metric.lower())
            if value and _RANK[value] >= _RANK[impact[metric]]:
                raised = value if _RANK[value] <= _RANK[default[metric]] else default[metric]
                if _RANK[raised] >= _RANK[impact[metric]]:
                    impact[metric], basis[metric] = raised, f"proof:{name}"
    # An access-control crossing made with a state-changing method wrote, not only read.
    method = (row.get("method") or "").upper()
    if cls in _ANON_CONTROL_CLASSES and method not in _READ_METHODS and impact["I"] == "N" \
            and _RANK[default["I"]] >= _RANK["L"]:
        impact["I"], basis["I"] = "L", f"proof:the crossing used {method}"
    vector = _cvss.Vector(AV="N", AC=ac, PR=pr, UI=ui, S=scope, **impact)
    impact_facts = tuple(f for f in facts if _FACT_BY_NAME[f].impact)
    return Derived(kind, cls, vector, basis, facts, impact_facts)
