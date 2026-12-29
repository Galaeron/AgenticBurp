"""Catalog rows of the finished OAuth flows (oauth_flow). WSTG-ATHZ-05's row is oauth_validator's,
which reads one request; WSTG-ATHZ-05.1 (server) and .2 (client) are the external references here.

Part of harness.coverage_model_catalog; import CHECK_CATALOG from harness.coverage_model.
"""
from __future__ import annotations

from harness.coverage_model_cells import Phase
from harness.coverage_model_checks import Check, ExternalRef, _is_oauth_flow

_SERVER = ("WSTG-ATHZ-05.1", "OAuth Authorization Server Weaknesses")
_CLIENT = ("WSTG-ATHZ-05.2", "OAuth Client Weaknesses")
_CONTROLS = (" Confirm only when it holds three times in a random order beside three controls, each with a new code; "
             "the client's own values succeed among them.")


def _row(check_id: str, title: str, label: str, how: str, cwe: int, name: str, wstg: tuple[str, str]) -> Check:
    return Check(check_id, title, Phase.ENDPOINT, label, _is_oauth_flow, "oauth_flow", how + _CONTROLS,
                 "OAuth authentication",
                 external_refs=(
                     ExternalRef("CWE", f"CWE-{cwe}", f"https://cwe.mitre.org/data/definitions/{cwe}.html", name),
                     ExternalRef("WSTG", wstg[0], "https://owasp.org/www-project-web-security-testing-guide/latest/", wstg[1])),
                 specific_classes=(label, label.replace("_", " ")))


OAUTH_ROWS: tuple[Check, ...] = (
    _row("AV-OAUTH-REDIRECT-01", "OAuth code sent to an address the client did not register", "oauth_redirect_address",
         "Ask for a code with changed forms of the registered redirect address and read, never visit, the Location.",
         601, "URL Redirection to Untrusted Site ('Open Redirect')", _SERVER),
    _row("AV-OAUTH-PKCE-01", "OAuth code taken without its code verifier", "oauth_pkce_bypass",
         "Redeem a code with a wrong verifier and with none, and codes of a flow whose challenge was left out or lowered; "
         "the token must open a captured read.", 1390, "Weak Authentication", _SERVER),
    _row("AV-OAUTH-REPLAY-01", "OAuth code redeemed twice", "oauth_code_replay",
         "Redeem one code twice; the second token must be another one and open a captured read.",
         294, "Authentication Bypass by Capture-replay", _SERVER),
    _row("AV-OAUTH-BINDING-01", "OAuth code redeemed by another client or for another address", "oauth_code_binding",
         "Redeem a code with another redirect address and as another client the run knows; the token must open a "
         "captured read.", 863, "Incorrect Authorization", _SERVER),
    _row("AV-OAUTH-LINK-01", "Login linked to another account through the OAuth callback", "oauth_account_link",
         "Finish one run identity's code in the session of a second one, where the client sends nothing that ties the two, "
         "and take the link off again with the application's own request.", 352, "Cross-Site Request Forgery (CSRF)", _CLIENT),
    _row("AV-OAUTH-SCOPE-01", "OAuth scope widened in the token request", "oauth_scope_upgrade",
         "Ask for more scope when redeeming a code than was agreed to; the token must open a captured read that is refused "
         "to the ordinary token.", 863, "Incorrect Authorization", _SERVER),
)
