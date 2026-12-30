"""The cross-site browser proof's policy and page: which requests one
PlaywrightDriver.cross_site_submit() call permits, the attacker page it answers with and
the victim cookie it seeds. Pure: no Playwright, nothing is sent. Sibling of
browser_driver.py, where every name stays importable."""
from __future__ import annotations

import html
from dataclasses import dataclass
from urllib.parse import urlsplit

from harness.browser_driver_policy import _ALLOWED_SCHEMES

# ---------------------------------------------------------------------------
# Cross-site browser PoC primitive -- pure route-policy half, no
# Playwright import. A SEPARATE, narrower policy from evaluate_browser_request
# above: that one governs an entire run's approved-origin browsing (any
# number of same-/cross-origin requests over the run's lifetime, credentials
# attached by origin match). This one governs exactly ONE
# PlaywrightDriver.cross_site_submit() call, which by construction permits
# exactly THREE requests and nothing else:
#   1. the synthesized "attacker" page -- never dispatched to the network at
#      all; FULFILLED locally by cross_site_submit with no real DNS/connect,
#      so `attacker_url` can be any placeholder hostname (on a different SITE
#      than the victim) without needing a second real HTTP host.
#   2. the one declared cross-origin state-changing request to `victim_url` --
#      allowed through to the real network UNCHANGED (no header added or
#      removed). The browser's OWN cookie jar + SameSite logic -- not this
#      policy -- decides whether the ambient session cookie rides along; the
#      whole point of the primitive is to observe what a real browser does
#      with real credentials, not to simulate or control that decision.
#   3. the GET-only independent readback at `readback_url`.
# Anything else -- a different URL, a subresource, a non-matching method, a
# non-navigation request, a redirect to an undeclared target -- fails closed
# (aborted). Authorization is never attached by this policy or by
# cross_site_submit at any point: the only identity channel an attacker-
# controlled cross-site page actually has is whatever the browser's cookie
# jar decides to send on its own, so that is the only channel this primitive
# exercises.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CrossSitePlan:
    """The exact, single-use set of requests ONE cross_site_submit() call
    permits. Built fresh per call from the caller's declared URLs -- never
    shared across calls, never widened after construction."""
    attacker_url: str
    victim_url: str
    victim_method: str
    readback_url: str


@dataclass(frozen=True)
class CrossSiteRequestDecision:
    """The outcome for one request the cross-site-submit route handler sees."""
    allow: bool
    fulfill_locally: bool
    reason: str


def evaluate_cross_site_submit_request(*, url: str, method: str, resource_type: str,
                                        is_navigation: bool, plan: CrossSitePlan,
                                        ) -> CrossSiteRequestDecision:
    """Pure, synchronous, no Playwright/I/O -- decide one request against a
    CrossSitePlan. FAIL CLOSED: only the plan's three EXACT (method, url)
    pairs are permitted, and only as top-level navigations
    (`is_navigation=True`) of a "document" resource_type -- never a
    subresource, a redirect-chain hop to a different URL, or any other
    method. `fulfill_locally=True` only for the attacker page: the caller
    MUST answer it with `route.fulfill(...)` (synthesized content), never
    `route.continue_()` (which would attempt a real network fetch this
    primitive neither needs nor controls)."""
    method_u = (method or "GET").upper()
    resource_type_l = (resource_type or "").lower()
    scheme = (urlsplit(url).scheme or "").lower()

    def blocked(reason: str) -> CrossSiteRequestDecision:
        return CrossSiteRequestDecision(allow=False, fulfill_locally=False, reason=reason)

    if scheme not in _ALLOWED_SCHEMES:
        return blocked(f"scheme '{scheme or url[:32]}' is not http/https")
    if not is_navigation:
        return blocked("only this call's declared top-level navigations are permitted (no subresources)")
    if resource_type_l != "document":
        return blocked(f"resource_type '{resource_type_l or '(unknown)'}' is not a navigation document")

    if url == plan.attacker_url and method_u == "GET":
        return CrossSiteRequestDecision(
            allow=True, fulfill_locally=True,
            reason="the synthesized attacker page -- fulfilled locally, never sent to the network")

    if url == plan.victim_url and method_u == plan.victim_method.upper():
        return CrossSiteRequestDecision(
            allow=True, fulfill_locally=False,
            reason="the one declared cross-site submission -- allowed through unchanged; the "
                   "browser's own cookie jar/SameSite logic decides credential delivery")

    if url == plan.readback_url and method_u == "GET":
        return CrossSiteRequestDecision(
            allow=True, fulfill_locally=False, reason="GET-only independent readback")

    return blocked(f"{method_u} {url} is not one of this call's three declared requests")


def _csrf_poc_html(victim_url: str, method: str, fields: dict) -> str:
    """The attacker page: a hidden form carrying `fields` to `victim_url`, auto-submitted."""
    inputs_html = "".join(
        f'<input type="hidden" name="{html.escape(str(k), quote=True)}" '
        f'value="{html.escape(str(v), quote=True)}">'
        for k, v in fields.items())
    return (
        "<!doctype html><html><body>"
        f'<form id="csrf-poc-form" action="{html.escape(victim_url, quote=True)}" '
        f'method="{method}">{inputs_html}</form>'
        '<script>document.getElementById("csrf-poc-form").submit();</script>'
        "</body></html>")


def _victim_cookie(name: str, value: str, domain: str, same_site: str | None,
                   secure: bool) -> dict:
    """The victim's session cookie; `sameSite` is omitted when `same_site` is None, so
    Chromium applies its own default to the freshly set cookie."""
    cookie: dict = {"name": name, "value": value, "domain": domain, "path": "/",
                    "secure": bool(secure)}
    if same_site is not None:
        cookie["sameSite"] = same_site
    return cookie
