"""CSRF confirmation leg (V32, WSTG-SESS-05 Cross Site Request Forgery).

A token-bearing, cookie-authenticated form can be confirmed when a tokenless
top-level GET performs the same state change and the authenticated redirect page
independently reads back a distinct submitted value. This covers applications
whose CSRF-token validation depends on the request method. SameSite=Strict blocks
the check; SameSite=Lax permits the top-level GET navigation.

Ordinary token-stripping POST replays remain observations rather than confirmation
because a successful status alone does not prove that the state changed.
"""
from __future__ import annotations
from harness import scope_lock

import logging
import re
import secrets
from dataclasses import dataclass
from typing import Callable
from urllib.parse import parse_qsl, urlsplit

import httpx

from harness import browser_driver, global_throttle, guardrails
from harness.intermediary_block import throttled
from harness.models import Finding, HttpExchange
from harness.safety_gate import GatedAsyncClient, SafetyGateBlocked
from .routing import LabelRule
from .base import Validator, ValidationResult
from . import effects as fx
from .csrf_other_session import other_session_note
from .injection_targets import replay_headers

log = logging.getLogger("harness.validators.csrf_validator")

_CSRF_TOKEN_NAMES = re.compile(
    r"(csrf|xsrf|_token|authenticity_token|__RequestVerificationToken|csrfmiddlewaretoken"
    r"|_csrf_token|anti.?forgery|nonce)",
    re.IGNORECASE)

_SAMESITE_RE = re.compile(r"SameSite\s*=\s*(Strict|Lax|None)", re.IGNORECASE)


def _has_csrf_token(exchange: HttpExchange) -> bool:
    """Check whether the original request carried any CSRF-like token."""
    body = exchange.request_body or ""
    url = exchange.url or ""
    headers = exchange.request_headers or {}
    for source in (body, url):
        if _CSRF_TOKEN_NAMES.search(source):
            return True
    for name in headers:
        if _CSRF_TOKEN_NAMES.search(name):
            return True
    return False


def _session_cookie_samesite(exchange: HttpExchange) -> str | None:
    """Return SameSite value of the session cookie, or None if no session cookie
    or no SameSite attribute."""
    return session_cookie_samesite([value for name, value in (exchange.response_headers or {}).items()
                                    if name.lower() == "set-cookie"])


# -- The Burp plane's forged-request probe, judged here ------
# Ported from the extension's CsrfLogic. Burp sends what a cross-site page could
# make the browser send (session cookie kept, token removed or invalidated, no
# header such a page cannot set, a foreign Origin), a no-cookie control, and
# reads the state back for a marker the forged request appended to one field.

_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_FORM_ENCTYPES = frozenset({"application/x-www-form-urlencoded", "multipart/form-data", "text/plain"})


@dataclass(frozen=True)
class CsrfReadBack:
    """Reads of the page showing the state: before the forged request, then twice after."""
    target: str
    field: str
    before_status: int
    before_has_marker: bool
    after_status: int
    after_has_marker: bool
    again_status: int
    again_has_marker: bool

    def shows_change(self) -> bool:
        """Before: read without the marker; after and again: both read with it --
        two, so a one-shot re-render of the submitted input is not stored state."""
        return (_ok(self.before_status) and not self.before_has_marker
                and _ok(self.after_status) and self.after_has_marker
                and _ok(self.again_status) and self.again_has_marker)

    def describe(self) -> str:
        def shown(flag: bool) -> str:
            return " (marker shown)" if flag else " (marker absent)"
        return (f"read-back GET {self.target} for the marker on field '{self.field}': before status="
                f"{self.before_status}{' (marker already present)' if self.before_has_marker else ''}"
                f", after status={self.after_status}{shown(self.after_has_marker)}"
                f", again status={self.again_status}{shown(self.again_has_marker)}")


@dataclass(frozen=True)
class CsrfProbe:
    """What one forged-request probe observed. A status of -1 = not sent or no response."""
    method: str
    cookie_auth_present: bool
    token_found: bool
    original_status: int = -1
    forged_status: int = -1
    anonymous_status: int = -1
    read_back: CsrfReadBack | None = None
    read_back_note: str = ""
    preflight: str | None = None
    samesite: str | None = None


@dataclass(frozen=True)
class CsrfJudgement:
    status: str       # confirmed | supported | rejected | invalid
    confidence: float
    summary: str
    detail: str = ""


def _ok(status: int | None) -> bool:
    return status is not None and 200 <= status < 300


def preflight_reason(method: str, content_type: str | None) -> str | None:
    """Why a cross-site page cannot make the browser send this request without a
    CORS preflight, or None if it can: a form sends only GET and POST with a form
    enctype; a fetch() with any other method or Content-Type is preflighted."""
    m = (method or "").strip().upper()
    if m in _SAFE_METHODS:
        return None
    if m and m != "POST":
        return f"a form cannot send {m}, and a cross-site fetch() with it needs a CORS preflight"
    essence = (content_type or "").split(";", 1)[0].strip().lower()
    if not essence or essence in _FORM_ENCTYPES:
        return None
    return f"a form cannot send Content-Type {essence}, and a cross-site fetch() with it needs a CORS preflight"


def _judge_forged(p: CsrfProbe) -> CsrfJudgement:
    method = (p.method or "").strip()
    if method.upper() in _SAFE_METHODS:
        return CsrfJudgement("invalid", 0.0, f"Method {method} is a safe method: CSRF protection is not "
                                             "expected here (a state change on GET/HEAD/OPTIONS is a different "
                                             "finding).")
    if not p.cookie_auth_present:
        return CsrfJudgement("rejected", 0.7, "This request is not cookie-authenticated: classic CSRF (a browser "
                                              "attaching session credentials to a cross-site request) does not "
                                              "apply to Bearer-token/API-key authentication. Not evidence the "
                                              "endpoint is safe from every cross-origin issue.")
    if p.samesite and p.samesite.lower() in ("strict", "lax"):
        return CsrfJudgement("rejected", 0.0, f"Session cookie has SameSite={p.samesite}: CSRF mitigated.",
                             f"SameSite={p.samesite} prevents cross-site request submission.")
    if not p.token_found:
        return CsrfJudgement("supported", 0.5, "A cookie-authenticated, state-changing request with no "
                                               "CSRF-token-shaped header or field: a passive signal, not a proven "
                                               "exploit (a strict SameSite cookie or a custom header check could "
                                               "still protect it).")
    read_back = p.read_back.describe() if p.read_back else f"read-back not run: {p.read_back_note or 'no read of the state was made'}"
    detail = (f"original status={p.original_status} | cookie only, token removed={p.forged_status}"
              f" | no cookie, no token={p.anonymous_status} | {read_back}")
    if not _ok(p.original_status):
        return CsrfJudgement("invalid", 0.0, f"The captured request did not succeed (status {p.original_status}), "
                                             "so there is no performed action to reproduce without the token.",
                             detail)
    if p.forged_status < 0:
        return CsrfJudgement("supported", 0.4, "A CSRF-token-shaped field was found but the removal probe was not "
                                               "run: a token field does not by itself prove it is validated.",
                             detail)
    if not _ok(p.forged_status):
        return CsrfJudgement("rejected", 0.85, f"The request was refused (status {p.forged_status}, was "
                                               f"{p.original_status} with the real token) once the token was "
                                               "removed and it was sent as a foreign page would send it: the token "
                                               "or the request's cross-site origin is checked.", detail)
    if p.anonymous_status < 0:
        return CsrfJudgement("supported", 0.5, f"The request still succeeded (status {p.forged_status}) with the "
                                               "token removed, but the no-cookie control was not run, so the "
                                               "success cannot be attributed to the session cookie.", detail)
    if _ok(p.anonymous_status):
        return CsrfJudgement("rejected", 0.6, f"The request also succeeded with no session cookie and no token "
                                              f"(status {p.anonymous_status}): the action is not gated on the "
                                              "session, so it is not CSRF.", detail)
    if p.anonymous_status < 300 or p.anonymous_status >= 500:
        return CsrfJudgement("supported", 0.5, f"The request still succeeded (status {p.forged_status}) with only "
                                               f"the session cookie, but the no-cookie control returned "
                                               f"{p.anonymous_status}, not a clean authentication refusal.", detail)
    if not (p.read_back and p.read_back.shows_change()):
        return CsrfJudgement("supported", 0.55, f"The request returned {p.forged_status} with only the ambient "
                                                f"session cookie and the token removed, and the no-cookie control "
                                                f"was refused (status {p.anonymous_status}), but no independent "
                                                "read-back showed a state change: a 2xx alone is not one.", detail)
    return CsrfJudgement("confirmed", 0.88, f"The request still succeeded (status {p.forged_status}) with only the "
                                            f"ambient session cookie and the token removed, the no-cookie control "
                                            f"was refused (status {p.anonymous_status}), and fresh reads show the "
                                            "marker the forged request submitted: the token is not enforced.",
                         detail)


def judge_csrf_probe(probe: CsrfProbe) -> CsrfJudgement:
    """The verdict on one forged-request probe, pure. A request that needs a CORS
    preflight from a foreign page is at most "supported", naming the preflight."""
    judged = _judge_forged(probe)
    if probe.preflight is None or judged.status not in ("confirmed", "supported"):
        return judged
    note = f"preflight needed: {probe.preflight}"
    return CsrfJudgement("supported", min(judged.confidence, 0.5),
                         f"Not CSRF as sent: {probe.preflight}; the browser sends it only if the target's CORS "
                         f"policy approves the foreign origin with credentials. What the probe saw: {judged.summary}",
                         f"{judged.detail} | {note}" if judged.detail else note)


def session_cookie_samesite(set_cookies: list[str]) -> str | None:
    """The session cookie's SameSite among these Set-Cookie values, read as
    _session_cookie_samesite reads a response: the first session-named cookie decides."""
    for value in set_cookies:
        cookie_name = value.split("=", 1)[0].strip().lower()
        if any(k in cookie_name for k in ("session", "sess", "sid", "auth", "token", "jwt")):
            m = _SAMESITE_RE.search(value)
            return m.group(1) if m else None
    return None


_SENSITIVE_FIELD = re.compile(r"pass|secret|token|key|otp|pin|card|cvv|ssn", re.IGNORECASE)


def _manual_verification(exchange: HttpExchange) -> str:
    """Operator guidance for a CSRF candidate the harness does not confirm.

    Plain steps plus a click-to-submit test form built from the captured write.
    Token fields are omitted and secret-looking values replaced, so the text is
    safe to show in reports. Nothing here is sent by the harness."""
    import html
    method = (exchange.method or "POST").upper()
    url = exchange.url or ""
    headers = {str(k).lower(): str(v) for k, v in (exchange.request_headers or {}).items()}
    body = exchange.request_body or ""
    lines = [
        "NEEDS MANUAL CHECK: CSRF is not confirmed automatically by this harness.",
        "To verify by hand (authorized testing only):",
        "  1. Log in to the application as a test user in your browser.",
    ]
    if "json" in headers.get("content-type", "") or body.lstrip().startswith(("{", "[")):
        lines += [
            "  2. This request has a JSON body. A cross-site HTML form cannot send JSON, so",
            "     re-send the same fields as an ordinary form (in Burp Repeater: change the",
            "     body to name=value pairs and Content-Type to application/x-www-form-urlencoded).",
            "  3. If the server rejects the form version, CSRF through a browser is unlikely.",
            "     If it accepts it, put those fields in an HTML form, open it from another",
            "     origin (a local file) while logged in, submit, and check whether data changed.",
        ]
        return "\n".join(lines)
    form_method = method if method in ("GET", "POST") else "POST"
    fields = [(k, v) for k, v in parse_qsl(body, keep_blank_values=True)
              if not _CSRF_TOKEN_NAMES.search(k or "")]
    inputs = "\n".join(
        f'  <input type="hidden" name="{html.escape(k, quote=True)}" '
        f'value="{"REPLACE_ME" if _SENSITIVE_FIELD.search(k) else html.escape(v, quote=True)}">'
        for k, v in fields)
    lines += [
        "  2. Save the form below as csrf-test.html, open it in that same browser (as a",
        "     local file, which is a different origin) and click \"Submit test\".",
        "  3. Reload the page that shows this data (for example account or settings).",
        "  Result: data changed -> CSRF likely (no token/Origin check on this request).",
        "          request rejected or data unchanged -> this form is not exploitable.",
    ]
    if method not in ("GET", "POST"):
        lines.append(f"  Note: the original method is {method}; a cross-site form can only send "
                     "GET/POST, so this needs a method-override parameter to apply.")
    lines += [
        "--- csrf-test.html ---",
        "<html><body>",
        f'<form action="{html.escape(url, quote=True)}" method="{form_method}">',
        inputs,
        '  <button type="submit">Submit test</button>',
        "</form>",
        "</body></html>",
    ]
    return "\n".join(line for line in lines if line != "")


def _readback_matches(body: str, submitted: list[tuple[str, str]]) -> bool:
    """Require an independently fetched response to contain a submitted value.

    Short/common values are ignored so an ordinary 200 page cannot accidentally
    confirm a state transition merely because it contains `1` or `on`.
    """
    rendered = body or ""
    return any(len(value.strip()) >= 5 and value in rendered for _, value in submitted)


def _primary_cookie(cookie_header: str) -> tuple[str, str] | None:
    """The first name=value pair in a Cookie header, or None. Good enough for
    a single ambient-session cookie -- the cross-site PoC's scope is proving ONE ambient
    cookie rides along cross-site, not picking the "right" one out of
    several the original capture may have carried."""
    for part in (cookie_header or "").split(";"):
        if "=" in part:
            name, _, value = part.strip().partition("=")
            if name:
                return name, value
    return None


def _cross_site_form_fields(exchange: HttpExchange) -> tuple[dict, list[tuple[str, str]]] | None:
    """Build the cross-site PoC's auto-submit form's fields from the captured request
    body. A real cross-site <form> can only carry
    application/x-www-form-urlencoded (or multipart) content, never raw
    JSON -- so this only ever applies to an urlencoded body; a JSON-bodied
    capture returns None (not form-submittable, nothing to prove with that
    shape).

    Swaps exactly ONE non-token field's value for a fresh, distinguishing
    token (secrets.token_hex) -- enough to prove an INDEPENDENTLY-submitted
    value reached victim state via the GET-only readback (_readback_matches),
    without needing every field to be a sentinel. Returns None when there is
    no eligible field to swap."""
    pairs = parse_qsl(exchange.request_body or "", keep_blank_values=True)
    if not pairs:
        return None
    token = secrets.token_hex(8)
    fields: dict = {}
    submitted: list[tuple[str, str]] = []
    swapped = False
    for k, v in pairs:
        if not swapped and not _CSRF_TOKEN_NAMES.search(k or ""):
            fields[k] = token
            submitted.append((k, token))
            swapped = True
        else:
            fields.setdefault(k, v)
    if not swapped:
        return None
    return fields, submitted


class CsrfValidator(Validator):
    name = "csrf"
    polling_excluded = True
    # Engagement-path labels this leg confirms (validators/routing.py).
    engagement_labels = LabelRule(phrases=("csrf", "cross-site request forgery", "cross site request forgery"))
    finding_classes = {"csrf", "cross-site request forgery", "cross site request forgery", "xsrf"}
    active = True
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS, fx.BROWSER})

    def __init__(self, *, allowed_hosts: list[str] | None = None, timeout: float = 10.0,
                 run_context=None, cross_site_poc_enabled: bool = False,
                 cross_site_readback_url: "Callable[[str], str] | None" = None,
                 other_session_token: bool = False):
        self.other_session_token = other_session_token   # csrf_other_session.py
        self.allowed_hosts = allowed_hosts or []
        self.timeout = timeout
        self.run_context = run_context
        # Cross-site browser PoC (default OFF, config: cross_site_poc.enabled): when True AND a
        # real browser driver is available AND `cross_site_readback_url` can
        # map the captured victim URL to a GET-only state-readback URL,
        # `validate()` attempts a REAL cross-site browser PoC (ambient
        # cookie, no header forged by us) instead of settling for the
        # RETIRED token-strip-replay-as-observation path below. See
        # `_attempt_cross_site_poc`.
        self.cross_site_poc_enabled = cross_site_poc_enabled
        self.cross_site_readback_url = cross_site_readback_url

    def applies(self, finding: Finding, exchange: HttpExchange) -> bool:
        if not super().applies(finding, exchange):
            return False
        method = (exchange.method or "GET").upper()
        return method in ("POST", "PUT", "PATCH", "DELETE")

    def _skip(self, why: str, guardrail=None) -> ValidationResult:
        return ValidationResult(self.name, "skipped", "csrf", summary=why,
                                guardrail=guardrail.to_dict() if guardrail else None)

    @staticmethod
    def _guided(result: ValidationResult, exchange: HttpExchange,
                headers_lower: dict) -> ValidationResult:
        """Attach manual-verification guidance when the request rides an ambient
        cookie (the only browser-deliverable CSRF shape). Bearer-only requests and
        SameSite/rejected outcomes never reach here or get none."""
        if "cookie" not in headers_lower or "authorization" in headers_lower:
            return result
        from dataclasses import replace
        return replace(result, manual_verification=_manual_verification(exchange))

    async def _attempt_cross_site_poc(self, exchange: HttpExchange, method: str,
                                      headers_lower: dict) -> "ValidationResult | None":
        """Attempt the real cross-site browser PoC instead of settling
        for the RETIRED token-strip-replay observation below. Returns a
        ValidationResult ONLY on a decisive CONFIRM; returns None for every
        other outcome (disabled, no driver, no ambient cookie, no readback
        mapping, the PoC ran but the victim stayed unchanged) so the caller
        falls through to the EXISTING 0.4 OBSERVATION path UNCHANGED -- this
        method only ever ADDS a confirm path, it never changes what
        "not confirmed" looks like.

        Requires an ambient Cookie (never an Authorization-only exchange --
        a bearer-only/non-ambient victim has nothing for this primitive's
        cookie jar to carry, so it is skipped here, by construction, exactly
        matching the "stays silent on bearer-only" control) and a body this
        validator can turn into form fields (urlencoded only -- see
        `_cross_site_form_fields`)."""
        if not self.cross_site_poc_enabled or self.cross_site_readback_url is None:
            return None
        if "authorization" in headers_lower:
            return None
        primary = _primary_cookie(headers_lower.get("cookie", ""))
        if primary is None:
            return None
        cookie_name, cookie_value = primary
        fields_info = _cross_site_form_fields(exchange)
        if fields_info is None:
            return None
        fields, submitted = fields_info

        if self.run_context.target_policy.restricts:
            # The browser follows this form's redirects itself, where no hop can be
            # checked against excluded paths, hosts or the engagement window.
            log.info("CSRF cross-site PoC not attempted: the run's target policy restricts "
                     "destinations, and this PoC's redirects cannot be checked against it")
            return None

        driver = browser_driver.default_driver()
        if driver is None:
            return None

        victim_url = exchange.url
        try:
            readback_url = self.cross_site_readback_url(victim_url)
        except Exception:  # boundary: no readback URL: no PoC, never a negative
            return None
        if not readback_url:
            return None

        scheme = urlsplit(victim_url).scheme or "http"
        cookie_domain = urlsplit(victim_url).hostname or ""
        if not cookie_domain:
            return None
        # Synthesized attacker origin -- NEVER dispatched to the real
        # network (cross_site_submit's own route policy fulfils it locally),
        # so this placeholder host needs no real DNS entry. It only needs to
        # be a different SITE than the victim, which any domain name is,
        # relative to the victim's loopback/IP-literal or distinct-hostname
        # origin.
        attacker_url = f"{scheme}://csrf-poc-attacker.localhost/csrf-poc-attacker"

        admission = getattr(self.run_context, "admission", None)
        try:
            result = await driver.cross_site_submit(
                attacker_url=attacker_url, victim_url=victim_url, victim_method=method,
                form_fields=fields, readback_url=readback_url,
                cookie_name=cookie_name, cookie_value=cookie_value,
                cookie_domain=cookie_domain, same_site=None,
                **({"admission": admission} if admission is not None else {}))
        except Exception as e:  # boundary: logged at debug
            log.debug("CSRF cross-site PoC attempt errored: %s", e)
            return None

        if result.load_error:
            return None

        if (result.submitted and result.readback_status is not None
                and 200 <= result.readback_status < 300
                and _readback_matches(result.readback_body, submitted)):
            names = ", ".join(k for k, _ in submitted)
            return ValidationResult(
                self.name, "confirmed", "csrf", confidence=0.95,
                summary=("A real cross-site browser PoC delivered the victim's AMBIENT session "
                         "cookie on a tokenless, cross-site auto-submit POST, and an "
                         "INDEPENDENT GET-only readback confirmed the resulting state change."),
                evidence=(f"Attacker-origin auto-submit form POSTed to {victim_url} "
                          f"(status {result.submit_status}); independent GET {readback_url} "
                          f"(status {result.readback_status}) read back the submitted "
                          f"field(s): {names}."))
        return None

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        host = urlsplit(exchange.url).hostname or ""
        if self.allowed_hosts and not scope_lock.host_in_scope(exchange.url, self.allowed_hosts):
            return self._skip(f"host {host!r} out of scope",
                              guardrails.make("scope", reason=f"host {host!r} out of scope"))

        method = (exchange.method or "GET").upper()
        if method not in ("POST", "PUT", "PATCH", "DELETE"):
            return self._skip("endpoint does not accept a state-changing method")

        samesite = _session_cookie_samesite(exchange)
        headers_lower = {str(k).lower(): str(v)
                         for k, v in (exchange.request_headers or {}).items()}

        # RETIRED: a tokenless GET replay of the
        # write, confirmed when that SAME response contained a submitted value. The
        # harness attached the session cookie itself, the "readback" was not
        # independent, and a server that merely echoes its query string confirmed
        # at 0.95 -- even with mutating replay off, since the write travelled as a
        # GET. The only remaining confirm path is the cross-site browser PoC below
        # (ambient cookie, fresh sentinel, independent GET readback); production
        # callers do not enable it, so a real-target CSRF candidate is reported
        # with manual verification guidance instead (_manual_verification).

        if samesite and samesite.lower() in ("strict", "lax"):
            return ValidationResult(
                self.name, "not_confirmed", "csrf", confidence=0.0,
                summary=f"Session cookie has SameSite={samesite} — CSRF mitigated.",
                evidence=f"SameSite={samesite} prevents cross-site request submission.")

        headers = replay_headers(exchange)
        strip_headers = dict(headers or {})
        for name in list(strip_headers.keys()):
            if _CSRF_TOKEN_NAMES.search(name):
                del strip_headers[name]

        body = exchange.request_body or ""
        stripped_body = _CSRF_TOKEN_NAMES.sub("REMOVED", body) if body else ""

        case_ref = finding.finding_id or "" if self.other_session_token else ""   # one shared write limit
        try:
            # Only through the run (Validator's no-run guard).
            from harness.run_context import TypedRequest
            from .transport import bind_session
            session_ref, request_headers = bind_session(self.run_context, strip_headers)
            outcome = await self.run_context.executor().execute(
                TypedRequest(method, exchange.url, headers=request_headers,
                             body=stripped_body or None),
                capability=self.name, session_ref=session_ref, case_ref=case_ref)
            if not outcome.executed:
                return self._guided(self._skip(
                    f"CSRF replay declined: {outcome.outcome}",
                    guardrails.Guardrail.from_dict(guardrails.from_outcome(outcome))),
                    exchange, headers_lower)
            if outcome.outcome == "error":
                return ValidationResult(self.name, "error", "csrf",
                                        summary=f"HTTP error during replay: {outcome.error}")
            status_code = outcome.status or 0
        except SafetyGateBlocked as e:
            return self._guided(self._skip(
                "mutating CSRF replay not authorized (set validators.allow_mutating_replay)",
                guardrails.from_authorization(e.decision)), exchange, headers_lower)
        except httpx.HTTPError as e:
            return ValidationResult(
                self.name, "error", "csrf", summary=f"HTTP error during replay: {e}")

        if 200 <= status_code < 300:
            poc_result = await self._attempt_cross_site_poc(exchange, method, headers_lower)
            if poc_result is not None:
                return poc_result

            token_present = _has_csrf_token(exchange)
            evidence_parts = [
                f"Replayed {method} {exchange.url} without CSRF token → {status_code}.",
            ]
            if not token_present:
                evidence_parts.append("Original request also carried no CSRF token.")
            if samesite:
                evidence_parts.append(f"Session cookie SameSite={samesite} (not protective).")
            else:
                evidence_parts.append("No SameSite attribute on session cookie.")

            # RETIRED (review 2026-09-09): a token-strip replay returning 2xx does
            # NOT prove CSRF -- it does not show a victim BROWSER can send the
            # request with AMBIENT credentials. Bearer/JSON APIs aren't ambient,
            # Origin/Referer may be enforced server-side, and a default SameSite=Lax
            # already blocks cross-site POSTs even with "no SameSite" in this
            # response. This no longer sets confirmed=True. Re-qualify: a cross-site
            # browser PoC that fires the request with the victim's ambient cookies
            # and independently verifies the state change, plus controls for
            # bearer-only requests, Origin enforcement and default-SameSite; only
            # then confirmed=True (and re-add "csrf" to the gate's LIVE set).
            return self._guided(ValidationResult(
                self.name, "not_confirmed", "csrf", confidence=0.4,
                summary=f"OBSERVATION (not confirmed): {method} request was accepted without an "
                        f"anti-CSRF token. NOT a confirmed CSRF -- needs a cross-site browser PoC "
                        f"with ambient credentials (this replay proves neither ambient-credential "
                        f"delivery nor absence of Origin/SameSite protection).",
                evidence=" ".join(evidence_parts)), exchange, headers_lower)

        if throttled(status_code):
            return self._guided(ValidationResult(
                self.name, "inconclusive", "csrf", confidence=0.0, 
                summary=f"Replay without CSRF token not decided: {throttled(status_code)}.",
                evidence=f"{method} {exchange.url} without token → {status_code}."), exchange, headers_lower)
        return await self._refused_without_token(exchange, method, headers_lower, status_code, case_ref)

    async def _refused_without_token(self, exchange: HttpExchange, method: str, headers_lower: dict,
                                     status_code: int, case_ref: str) -> ValidationResult:
        """The form checks its token. With other_session_token: is it tied to the session?"""
        evidence = f"{method} {exchange.url} without token → {status_code}."
        accepted, seen = False, ""
        if self.other_session_token and status_code >= 400:
            try:
                accepted, seen = await other_session_note(
                    self.run_context, exchange, method, _CSRF_TOKEN_NAMES, capability=self.name,
                    case_ref=case_ref)
            except SafetyGateBlocked as e:
                seen = f"another user's token was not tried: {e.decision.reason}"
        if accepted:
            return self._guided(ValidationResult(
                self.name, "not_confirmed", "csrf", confidence=0.5,
                summary="OBSERVATION (not confirmed): the anti-CSRF token is checked but not tied to the session: "
                        "a token given to another user is accepted in this one. NOT a confirmed CSRF until a "
                        "cross-site page does it in a browser.",
                evidence=f"{evidence} {seen}."), exchange, headers_lower)
        return ValidationResult(
            self.name, "not_confirmed", "csrf", confidence=0.0,
            summary=f"Replay without CSRF token returned {status_code} (rejected).",
            evidence=evidence + (f" {seen}." if seen else ""))
