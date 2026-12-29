"""Catalog rows of the password-reset flow (reset_flow). WSTG-ATHN-09's row is reset_token's, which judges
how predictable the tokens are; it is the external reference here.

Part of harness.coverage_model_catalog; import CHECK_CATALOG from harness.coverage_model.
"""
from __future__ import annotations

from harness.coverage_model_cells import Phase
from harness.coverage_model_checks import Check, ExternalRef, _is_reset_flow

_PROOF = (" Confirm only when it holds three times in a random order beside three controls, on accounts the run owns; "
          "the passwords are put back.")
_RECOVERY = "Weak Password Recovery Mechanism for Forgotten Password"


def _check(check_id: str, title: str, label: str, how: str, cwe: int = 640, name: str = _RECOVERY) -> Check:
    return Check(check_id, title, Phase.ENDPOINT, label, _is_reset_flow, "reset_flow", how + _PROOF, "password reset",
                 external_refs=(
                     ExternalRef("CWE", f"CWE-{cwe}", f"https://cwe.mitre.org/data/definitions/{cwe}.html", name),
                     ExternalRef("WSTG", "WSTG-ATHN-09", "https://owasp.org/www-project-web-security-testing-guide/latest/",
                                 "Testing for Weak Password Change or Reset Functionalities")),
                 specific_classes=(label, label.replace("_", " ")))


RESET_ROWS: tuple[Check, ...] = (
    _check("AV-RESET-HOST-01", "Mailed reset link points at another host", "reset_link_poisoning",
           "Ask for a reset mail with a host name of ours in Host, X-Forwarded-Host, Forwarded and their like, one at a time, "
           "and read in the run's own mailbox whether the link with the token goes there; it is not visited."),
    _check("AV-RESET-REUSE-01", "Reset token used twice", "reset_token_reuse",
           "Set a second, different password with a used token and log in with it."),
    _check("AV-RESET-SWAP-01", "Reset token of one account used for another", "reset_account_swap",
           "Send one run identity's token with a second one's name and log in as the second with the new password.",
           639, "Authorization Bypass Through User-Controlled Key"),
    _check("AV-RESET-BOUND-01", "Password set without the mailed token", "reset_without_token",
           "Set a password without a token, with an empty one and with a made-up one, and log in with it."),
    _check("AV-RESET-CHANGE-01", "Reset token survives a password change", "reset_token_outlives_change",
           "Ask for a token, change the password on the account page, then set another one with the token and log in with it."),
)
