"""The pure per-request policy of the headless-browser driver: which browser request may go
out and with which identity, the cancel-signal check, and the identity helpers the router and the
upload helpers share. No Playwright import; part of harness.browser_driver, which re-exports every
name here (import them from there). The router and the upload helpers import this module directly,
never the browser_driver facade.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from harness import masked_values, request_meaning
from harness.run_context_scope import ScopePolicy

if TYPE_CHECKING:  # pragma: no cover - type-checking only, no runtime import cost
    from harness.run_context import RequestBudget
    from harness.safety_gate import SafetyGate
    from harness.target_request_policy import TargetRequestPolicy


# Schemes a browser-driven request may use. Fail closed: ws/wss, blob:,
# file:, data: (and anything else) are blocked outright, as a navigation or
# as a subresource.
_ALLOWED_SCHEMES = frozenset({"http", "https"})


# Playwright's `request.resource_type` values this driver forwards. Everything
# else -- "websocket", "eventsource", "media", "manifest", "texttrack",
# Playwright's "other" catch-all (what a download-style response typically
# surfaces as through routing, since there is no distinct "download"
# resource_type), and any resource_type this driver has never seen -- is
# blocked by NOT being in this allow-list. Fail-closed by construction.
_ALLOWED_RESOURCE_TYPES = frozenset({
    "document", "script", "xhr", "fetch", "image", "stylesheet", "font",
})


@dataclass(frozen=True)
class BrowserRequestDecision:
    """The outcome for one intercepted browser request."""
    allow: bool
    attach_credentials: bool
    reason: str


def _policy_denial(policy: "TargetRequestPolicy", url: str, method: str, headers: dict | None, own_login: bool) -> str:
    """Why the run's target policy refuses this request, or ""."""
    try:
        denial = policy.denial_reason(url, headers)
        if not denial and not own_login and request_meaning.writes(request_meaning.asked_methods(method, url, headers)):
            denial = policy.listed_login_denial(url)
    except Exception as e:  # boundary: a policy that cannot be evaluated blocks
        denial = f"the target policy could not be evaluated ({type(e).__name__})"
    return denial


def evaluate_browser_request(*, url: str, method: str, resource_type: str,
                              is_navigation: bool, run_origin: str,
                              scope: ScopePolicy,
                              gate: "SafetyGate | None" = None,
                              budget: "RequestBudget | None" = None,
                              target_policy: "TargetRequestPolicy | None" = None,
                              headers: dict | None = None, own_login: bool = False,
                              ) -> "BrowserRequestDecision":
    """Decide whether one browser-driven request may proceed, and whether the
    captured identity's credentials (Authorization) may be attached to it.

    Pure and synchronous when `gate` and `budget` are both omitted (the
    default, and the case for every caller/test that passes neither) -- no
    Playwright, no I/O -- so it is exercised directly by unit tests and reused
    unchanged by the real interception handler in `PlaywrightDriver.visit`.
    FAIL CLOSED throughout: an unrecognised scheme, an unrecognised
    resource_type, or an out-of-scope origin blocks the request; credentials
    attach only when the request's origin is the exact origin the run
    navigated to (`run_origin`) -- never forwarded cross-origin, even to
    another in-scope host.

    `target_policy` is the run's target request policy (captured-only operation,
    excluded paths, engagement terms), the one every other send of the run obeys.
    It is checked on every request whatever its method, right after scope, and a
    policy that cannot be evaluated blocks. `headers` are the request's own, for a path
    that one of them names. The identity router always passes one. A request that is no read
    may not go to a login of engagement_terms.password_accounts, whoever asks; `own_login`
    marks the one login a check declares and types (TunnelSeat.send_own), judged there.

    `gate`/`budget` (opt-in): when a `gate` is supplied, a same-origin
    MUTATING (non-GET) subrequest is additionally routed through it, mirroring
    the scope -> gate -> budget order `TargetTransport.execute` enforces for
    every other outbound send -- so browser-originated mutating traffic no
    longer bypasses the run's single RunContext capability policy. A GET
    request never consults the gate: `scope` and `target_policy` decide it, and
    the gate only adds the mutation decision on top of them. When a `budget` is supplied, it is
    reserved (1 unit) as the LAST step, only for a request that is otherwise
    allowed -- a request blocked by scheme/resource_type/scope/method/gate
    NEVER reserves budget. This makes the function SIDE-EFFECTFUL (it reserves
    budget) ONLY when `budget` is passed; with `gate=None, budget=None` it stays
    pure: it decides from the request alone and reserves nothing.
    """
    method_u = (method or "GET").upper()
    resource_type_l = (resource_type or "").lower()
    scheme = (urlsplit(url).scheme or "").lower()
    request_origin = ScopePolicy.origin_of(url)
    same_origin_as_run = request_origin == ScopePolicy.origin_of(run_origin)

    def blocked(reason: str) -> "BrowserRequestDecision":
        return BrowserRequestDecision(allow=False, attach_credentials=False, reason=reason)

    if scheme not in _ALLOWED_SCHEMES:
        return blocked(f"scheme '{scheme or url[:32]}' is not http/https")

    if resource_type_l not in _ALLOWED_RESOURCE_TYPES:
        return blocked(
            f"resource_type '{resource_type_l or '(unknown)'}' is not permitted "
            "(service worker / websocket / download-like / unrecognised types "
            "are conservatively blocked)")

    if not scope.in_scope(url):
        return blocked(f"origin '{request_origin}' is not in scope")

    if target_policy is not None:
        if denial := _policy_denial(target_policy, url, method_u, headers, own_login):
            return blocked(denial)

    if masked := masked_values.refusal(url):
        return blocked(masked)

    if is_navigation:
        if method_u != "GET":
            return blocked(f"navigation method '{method_u}' is not GET")
    else:
        if method_u != "GET" and not same_origin_as_run:
            return blocked(
                f"non-GET subrequest to '{request_origin}' is not same-origin as "
                f"run origin '{run_origin}'")

    # Mirror TargetTransport.execute's scope -> gate -> budget order.
    # Everything above is a scope/method/shape check; from here on the request
    # is otherwise allowed, so the gate (mutating methods only) and then the
    # budget (any allowed request) get the final say -- in that order, so a
    # gate-denied request never reserves budget.
    if gate is not None and method_u != "GET":
        gate_decision = gate.authorize(validator_name="browser", method=method_u, url=url)
        if not gate_decision.allowed:
            return blocked(f"gate denied browser {method_u}: {gate_decision.reason}")

    if budget is not None and not budget.reserve(1):
        return blocked("browser request budget exhausted")

    return BrowserRequestDecision(
        allow=True,
        attach_credentials=same_origin_as_run,
        reason=("in scope, same-origin -- credentials attached" if same_origin_as_run
                else "in scope, cross-origin -- no credentials attached"))


def is_cancelled(cancel) -> bool:
    """Normalises the two accepted cancel-signal shapes -- an `asyncio.Event`,
    or a zero-arg callable returning truthy -- into a plain bool. `None` means
    never cancelled. Stdlib-only, so the cancellation seam the route handler
    checks on every request is directly unit-testable without a browser."""
    if cancel is None:
        return False
    if isinstance(cancel, asyncio.Event):
        return cancel.is_set()
    if callable(cancel):
        return bool(cancel())
    # run_context.CancelToken (what validators and engagement discovery
    # pass) is neither an Event nor callable; it used to read as never cancelled.
    if hasattr(cancel, "cancelled"):
        return bool(cancel.cancelled)
    return False


# Playwright resource_type values that represent a request the PAGE's own JS
# issued (fetch()/XMLHttpRequest) -- as opposed to the navigation document
# itself or a passive subresource (image/stylesheet/font/script). These are
# exactly the requests a passive/HTML-only crawl can never see the real shape
# of, which is what `PlaywrightDriver.capture_requests` below exists to capture.
_JS_ISSUED_RESOURCE_TYPES = frozenset({"xhr", "fetch"})


def _with_identity(exchange: dict, run_origin: str, headers: dict | None) -> dict:
    """The identity router attaches the principal's credentials OUTSIDE the browser
    (see _IdentityRouter._send), so the request the page reports carries none. A
    same-origin capture is recorded with the credentials it was actually sent with,
    so engagement_builder binds it to its principal instead of to anonymous."""
    if not headers or ScopePolicy.origin_of(exchange.get("url") or "") != run_origin:
        return exchange
    names = {k.lower() for k in headers}
    request_headers = {k: v for k, v in (exchange.get("request_headers") or {}).items()
                       if k.lower() not in names}
    request_headers.update(headers)
    return {**exchange, "request_headers": request_headers}


def _extra_headers_and_cookies(headers: dict | None, url: str):
    """Split an identity's request headers into its non-cookie headers (carries
    Authorization) and its cookies, parsed into add_cookies()-shaped entries for
    the URL host, so an AUTHENTICATED XSS sink is tested as that identity,
    not anonymously. Neither goes to the browser any more; _IdentityRouter
    adds both to the requests it sends to the exact run origin."""
    headers = headers or {}
    extra: dict = {}
    cookie_val = ""
    for k, v in headers.items():
        if (k or "").lower() == "cookie":
            cookie_val = v or ""
        elif k:
            extra[k] = v
    cookies: list[dict] = []
    if cookie_val:
        from urllib.parse import urlsplit
        host = urlsplit(url).hostname or ""
        for part in cookie_val.split(";"):
            if "=" in part:
                name, _, value = part.strip().partition("=")
                if name and host:
                    cookies.append({"name": name, "value": value, "domain": host, "path": "/"})
    return (extra or None), cookies


async def _quietly(awaitable) -> None:
    try:
        await awaitable
    except Exception:  # boundary: cleanup
        pass
