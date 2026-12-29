"""Catalog rows about what a page keeps in the browser and what its script policy and its service worker let
in (browser_storage).

Part of harness.coverage_model_catalog, which is full; import CHECK_CATALOG from
harness.coverage_model, not from here.
"""
from __future__ import annotations

from harness.coverage_model_catalog_isolation import _CWE, _is_login_page
from harness.coverage_model_cells import Phase
from harness.coverage_model_checks import Check, ExternalRef, _is_page_read

STORAGE_ROWS: tuple[Check, ...] = (
    Check("WSTG-CLNT-12", "Browser Storage", Phase.ENDPOINT,
          "stored_credential", _is_login_page, "browser_storage",
          "Open the page, close the browser and start it again on the same profile, and read localStorage, IndexedDB "
          "and Cache Storage; confirm only a credential that, sent alone, reads the account in random order "
          "against the same text with a few characters changed. Values are kept as digests.",
          "Information disclosure vulnerabilities",
          external_refs=(ExternalRef("CWE", "CWE-922", _CWE + "922.html", "Insecure Storage of Sensitive Information"),),
          specific_classes=("stored_credential", "stored credential", "credential in browser storage",
                            "token in local storage", "token in localstorage")),
    Check("AV-CLNT-LOGOUT-01", "Credential left in the browser after logout", Phase.ENDPOINT,
          "credential_kept_after_logout", _is_login_page, "browser_storage",
          "Sign in with a login the run declares, use the page's own logout, and read the browser's stores; "
          "confirm only a credential that is still there and still reads the account, after two logouts.",
          "Authentication vulnerabilities",
          external_refs=(ExternalRef("CWE", "CWE-613", _CWE + "613.html", "Insufficient Session Expiration"),),
          specific_classes=("credential_kept_after_logout", "credential kept after logout")),
    Check("WSTG-ATHN-06", "Browser Cache Weaknesses", Phase.ENDPOINT,
          "cached_account_page", _is_login_page, "browser_storage",
          "Sign in with a login the run declares, use the page's own logout, and open the page again by the back "
          "button and in a new tab; confirm only when the account's text is there and the target was not asked, in "
          "random order against a visitor who never signed in.",
          "Information disclosure vulnerabilities",
          external_refs=(ExternalRef("CWE", "CWE-525", _CWE + "525.html",
                                     "Use of Web Browser Cache Containing Sensitive Information"),),
          specific_classes=("cached_account_page", "cached account page", "browser cache weakness",
                            "browser cache weaknesses")),
    Check("AV-CLNT-CSP-01", "Script policy that does not hold", Phase.ENDPOINT,
          "script_policy_gap", _is_page_read, "browser_storage",
          "Put a harmless marker into the page inside the browser, where a parameter comes back as markup, in the "
          "forms the policy leaves open (wildcard, repeated nonce, no base-uri, JSONP, trusted loader); confirm only "
          "when it runs in random order while the policy stops the plain inline marker.",
          "Cross-site scripting (content security policy)",
          external_refs=(ExternalRef("CWE", "CWE-693", _CWE + "693.html", "Protection Mechanism Failure"),),
          specific_classes=("script_policy_gap", "script policy gap", "script policy bypass")),
    Check("AV-CLNT-SW-01", "Service worker that takes a stranger's script", Phase.ENDPOINT,
          "service_worker_script", _is_page_read, "browser_storage",
          "Where a page registers a service worker, ask its address and the page's for a script of ours, answered in "
          "the browser; confirm only when a worker that knows our number is registered in a throw-away context, in "
          "random order against the captured address.",
          "DOM-based vulnerabilities",
          external_refs=(ExternalRef("CWE", "CWE-829", _CWE + "829.html",
                                     "Inclusion of Functionality from Untrusted Control Sphere"),),
          specific_classes=("service_worker_script", "service worker script", "service worker takeover")),
)
