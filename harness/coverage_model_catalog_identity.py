"""Catalog rows of validators.session_identity (whose session, whose name, which identifier) and of
validators.password_checks.

Part of harness.coverage_model_catalog; import CHECK_CATALOG from harness.coverage_model.
"""
from __future__ import annotations

from collections.abc import Callable

from harness.coverage_model_cells import Phase, captured_parameter_names
from harness.coverage_model_checks import Check, ExternalRef, _accepts_create, _has_auth_endpoint


def _is_first_step(endpoint: dict) -> tuple[bool, str]:
    path = (endpoint.get("path") or "").lower()
    words = ("forgot", "reset", "recover", "regist", "signup", "sign-up", "join", "step", "wizard")
    if "POST" in (endpoint.get("methods") or ()) and any(w in path for w in words):
        return True, "a first step that may keep a name in the session"
    return False, "no reset, registration or wizard step"


def _is_registration_path(endpoint: dict) -> tuple[bool, str]:
    path = (endpoint.get("path") or "").lower()
    if "POST" in (endpoint.get("methods") or ()) and any(w in path for w in ("regist", "signup", "sign-up", "join", "enrol")):
        return True, "a registration"
    return False, "no registration"


def _has_captcha(endpoint: dict) -> tuple[bool, str]:
    if any("captcha" in n.lower() or "turnstile" in n.lower() for n in captured_parameter_names(endpoint)):
        return True, "the captured request carries a captcha answer"
    return False, "no captcha answer in the captured request"


def _is_passkey_flow(endpoint: dict) -> tuple[bool, str]:
    path = (endpoint.get("path") or "").lower()
    if any(w in path for w in ("passkey", "webauthn", "fido", "assertion", "attestation")):
        return True, "a request of a passkey flow"
    return False, "no passkey flow"


def _is_login_path(endpoint: dict) -> tuple[bool, str]:
    path = (endpoint.get("path") or "").lower()
    if "POST" in (endpoint.get("methods") or ()) and any(w in path for w in ("login", "signin", "sign-in", "logon", "auth", "session")):
        return True, "a login"
    return False, "no login"


def _identity_row(check_id: str, title: str, label: str, applies: Callable[[dict], tuple[bool, str]], leg: str, how: str, cwe: int,
         name: str) -> Check:
    return Check(check_id, title, Phase.ENDPOINT, label, applies, leg, how, "Authentication vulnerabilities",
                 external_refs=(ExternalRef("CWE", f"CWE-{cwe}", f"https://cwe.mitre.org/data/definitions/{cwe}.html", name),),
                 specific_classes=(label, label.replace("_", " ")))


IDENTITY_ROWS: tuple[Check, ...] = (
    _identity_row("WSTG-SESS-08", "Session puzzling", "session_puzzling", _is_first_step, "session_puzzling",
         "Send a captured first step (reset, registration, wizard) with the name of a run account in new sessions and "
         "read a page of that account; sessions without the step and with nobody's name are the controls.",
         841, "Improper Enforcement of Behavioral Workflow"),
    _identity_row("WSTG-SESS-11", "Several sessions of one account at once", "parallel_sessions", _has_auth_endpoint, "parallel_sessions",
         "Log in twice as one run account and read a page with the first session; confirm only where the engagement "
         "terms say that one session is the rule.",
         613, "Insufficient Session Expiration"),
    _identity_row("AV-ID-ORDER-01", "Object identifiers that can be computed", "computable_identifier", _accepts_create, "computable_ids",
         "Make two objects as one run account and one between them as another, compute the ids between the first two (50 "
         "at most) and read them; the visitor and the first account's list are the controls.",
         340, "Generation of Predictable Numbers or Identifiers"),
    _identity_row("WSTG-IDNT-05", "Account names that look the same", "lookalike_account", _is_registration_path, "lookalike_name",
         "Register a name that only looks like a run account's and compare the code points and the displayed form of "
         "both on a captured page.",
         1007, "Insufficient Visual Distinction of Homoglyphs Presented to User"),
    _identity_row("AV-CAPTCHA-01", "A captcha that is not checked", "captcha_bypass", _has_captcha, "captcha_bypass",
         "Send a captured login or create with the used, a made-up, an empty and no captcha answer; the action must "
         "happen with one of the first two and not without an answer. Nothing is solved.",
         804, "Guessable CAPTCHA"),
    _identity_row("AV-PASSKEY-01", "A passkey login that is not checked", "passkey_bypass", _is_passkey_flow, "passkey",
         "Register a key the test makes for a run account and log in with one point changed: signature, used challenge, "
         "origin, RP ID, user verification, another account's credential id.",
         287, "Improper Authentication"),
    Check("WSTG-ATHN-02", "Default and guessable passwords", Phase.ENDPOINT, "default_credentials", _is_login_path, "password_checks",
          "For accounts in engagement_terms.password_accounts only, five tries each in the whole engagement: a random password, "
          "the recognised product's default or an entry of the operator's file, a second random one, and what worked once more.",
          "Authentication vulnerabilities",
          external_refs=(ExternalRef("CWE", "CWE-1392", "https://cwe.mitre.org/data/definitions/1392.html", "Use of Default Credentials"),
                         ExternalRef("CWE", "CWE-521", "https://cwe.mitre.org/data/definitions/521.html", "Weak Password Requirements")),
          specific_classes=("default_credentials", "default credentials", "default_password", "default password",
                            "guessable_password", "guessable password")),
)
