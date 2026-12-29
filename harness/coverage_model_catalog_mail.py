"""Catalog rows of the checks that follow a mail the target sends (reset_flow). Import them from
harness.coverage_model, the facade: coverage_model_catalog_values puts them beside its own rows.
"""
from __future__ import annotations

import re

from harness.coverage_model_cells import Phase
from harness.coverage_model_checks import Check, ExternalRef, _query_and_body_keys

_RESET_PATH = re.compile(r"forgot|reset|recover|lost[-_]?pass|remind", re.I)
_WSTG = ExternalRef("WSTG", "WSTG-ATHN-09",
                    "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/"
                    "04-Authentication_Testing/09-Testing_for_Weak_Password_Change_or_Reset_Functionalities",
                    "Testing for Weak Password Change or Reset Functionalities")
_CWE_640 = ExternalRef("CWE", "CWE-640", "https://cwe.mitre.org/data/definitions/640.html",
                       "Weak Password Recovery Mechanism for Forgotten Password")


def _asks_for_a_reset(endpoint: dict) -> tuple[bool, str]:
    """A POST to a forgotten-password address that names an account and carries no password."""
    if not {"POST", "PUT"} & set(endpoint.get("methods", ())) or not _RESET_PATH.search(endpoint.get("path", "") or ""):
        return False, "not a request that asks for a password reset"
    keys = {k.lower().replace("_", "").replace("-", "") for k in _query_and_body_keys(endpoint)}
    if any("pass" in k or "pwd" in k for k in keys):
        return False, "this request sets the new password"
    if not keys & {"email", "username", "user", "login", "userid", "useremail", "emailaddress", "mail", "account", "accountid", "identifier"}:
        return False, "the captured request names no account"
    return True, "asks for a password reset by mail"


RESET_ROWS: tuple[Check, ...] = (
    Check("AV-RESET-LINK-01", "Password-reset link points to the host the request names", Phase.ENDPOINT,
          "reset_link_poisoning", _asks_for_a_reset, "reset_flow",
          "On a run-owned identity with a mailbox: the reset request with a random host of ours in Host, "
          "X-Forwarded-Host, Forwarded, X-Host and X-Forwarded-Server, one at a time; confirms when the mailed "
          "link has our host and the token, repeated in a random order against the plain request",
          external_refs=(_CWE_640, _WSTG)),
    Check("AV-RESET-REUSE-01", "Password-reset token works twice", Phase.ENDPOINT,
          "reset_token_reuse", _asks_for_a_reset, "reset_flow",
          "On a run-owned identity with a mailbox: one token sets a password, then a second one; confirms "
          "when the second one logs in and a made-up token set none. The password is put back",
          external_refs=(_CWE_640, _WSTG)),
    Check("AV-RESET-REVOKE-01", "Password-reset token outlives a password change", Phase.ENDPOINT,
          "reset_token_not_revoked", _asks_for_a_reset, "reset_flow",
          "On a run-owned identity with a mailbox: ask for a token, change the password on the account page, "
          "then set another one with that token; confirms when it logs in. The password is put back",
          external_refs=(_CWE_640, _WSTG)),
    Check("AV-RESET-SWAP-01", "Password-reset token of one account sets another's password", Phase.ENDPOINT,
          "reset_account_swap", _asks_for_a_reset, "reset_flow",
          "With two run-owned identities: the token of the first and the name of the second; confirms when "
          "the second one's login takes the new password. Both passwords are put back",
          external_refs=(ExternalRef("CWE", "CWE-639", "https://cwe.mitre.org/data/definitions/639.html",
                                     "Authorization Bypass Through User-Controlled Key"), _WSTG)),
    Check("AV-RESET-UNCHECKED-01", "New password without a valid reset token", Phase.ENDPOINT,
          "reset_token_unchecked", _asks_for_a_reset, "reset_flow",
          "On a run-owned identity with a mailbox: after the plain flow worked, a new password with a made-up, "
          "an empty and no token; confirms when one of them logs in. The password is put back",
          external_refs=(_CWE_640, _WSTG)),
)
