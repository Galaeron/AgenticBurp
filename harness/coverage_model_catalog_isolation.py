"""Catalog rows about what another website gets of a page, proven in the browser (browser_isolation).

Part of harness.coverage_model_catalog, which is full; import CHECK_CATALOG from
harness.coverage_model, not from here.
"""
from __future__ import annotations

from harness.coverage_model_cells import Phase
from harness.coverage_model_checks import Check, ExternalRef, _is_authed, _is_get, _is_page_read

_CWE = "https://cwe.mitre.org/data/definitions/"


def _is_login_read(endpoint: dict) -> tuple[bool, str]:
    """browser_isolation: a GET some identity is let into. Whether its login is a cookie is decided at
    readiness from the capture."""
    if not _is_get(endpoint)[0]:
        return False, "no GET another website could load"
    if not _is_authed(endpoint)[0]:
        return False, "no signed-in read known here: nothing of a user to get"
    return True, "a signed-in read another website could load"


def _is_login_page(endpoint: dict) -> tuple[bool, str]:
    applies, why = _is_login_read(endpoint)
    return _is_page_read(endpoint) if applies else (applies, why)


ISOLATION_ROWS: tuple[Check, ...] = (
    Check("AV-CLNT-FRAME-01", "Clickjacking shown in the browser", Phase.ENDPOINT,
          "framed_action", _is_login_page, "browser_isolation",
          "Open the page in a frame of another site with the login as the browser sends it, and click its "
          "buttons there; confirm only when the frame shows the signed-in state and a click makes the page "
          "send a write, in random order against the same frame without the login. The click is held in the "
          "browser and never sent.",
          "Clickjacking",
          external_refs=(ExternalRef("CWE", "CWE-1021", _CWE + "1021.html",
                                     "Improper Restriction of Rendered UI Layers or Frames"),),
          specific_classes=("framed_action", "framed action", "ui redress", "ui redressing", "clickjacked action")),
    Check("WSTG-CLNT-13", "Cross Site Script Inclusion", Phase.ENDPOINT,
          "script_inclusion", _is_login_read, "browser_isolation",
          "Load the address by a script tag of another site and read what it leaves there (a callback, a "
          "global); confirm only when a value follows the login in random order and the address holds it "
          "on its own site too. Values are compared as digests.",
          "Access control vulnerabilities",
          external_refs=(ExternalRef("CWE", "CWE-1275", _CWE + "1275.html",
                                     "Sensitive Cookie with Improper SameSite Attribute"),),
          specific_classes=("script_inclusion", "script inclusion", "cross site script inclusion", "xssi",
                            "json hijacking", "jsonp data leak")),
    Check("AV-CLNT-LEAK-01", "Cross-site leaks (XS-Leaks)", Phase.ENDPOINT,
          "cross_site_leak", _is_login_read, "browser_isolation",
          "Open the address from another site in a frame, a window, as an image and as a script, and compare "
          "what any page can see (frames, errors, size, a cut window, focus, messages) between signed in and "
          "not, or the user's own object and one that does not exist; confirm only a sign that follows the "
          "state in random order. No time is measured.",
          "Access control vulnerabilities",
          external_refs=(ExternalRef("CWE", "CWE-203", _CWE + "203.html", "Observable Discrepancy"),),
          specific_classes=("cross_site_leak", "cross site leak", "xs-leak", "xs leak", "xsleak", "xs-leaks")),
)
