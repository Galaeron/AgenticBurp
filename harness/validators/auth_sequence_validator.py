"""
Stateful authentication-mechanism confirmation legs.

The auth-family bugs (broken authentication, OWASP A07) can't be confirmed by the
single-request replay-and-diff shape -- each needs a multi-request FLOW with a
state boundary. This leg confirms the three that have a clean, deterministic
oracle, dispatched by the finding's class:

  - session_fixation      -- an attacker-plantable id carries a SUCCESSFUL login:
                             the pre-auth id is not rotated, or is rotated but the
                             OLD id is not invalidated (F1), or the login adopts a
                             made-up id the client chose, in a cookie or in the
                             URL (F2); that id alone then reaches an authenticated
                             page an anonymous request cannot. An unrotated or
                             adopted id without that proof or a failed login is
                             only a candidate. A held control needs every probe to
                             hold: the new id reaches the page while the old (F1)
                             and made-up (F2) ids alone are denied there; a URL id
                             the login did not adopt neither holds nor blocks it.
  - session_id_in_url      -- WSTG-SESS-04, CWE-598 (owner answer 5): the session id
                             travels in the URL and that id alone reads as the
                             logged-in user, while a made-up URL id is denied.
                             Otherwise an observation, never a negative.
  - weak_password_policy   -- a trivially weak password is ACCEPTED at registration
                             (throwaway account), i.e. no strength policy.
  - username_enumeration   -- a login/reset response DISCRIMINATES a valid account
                             from an invalid one (after masking the echoed username),
                             leaking which usernames exist.
  - session_timeout        -- logout invalidation (WSTG-SESS-06): a FRESH
                             throwaway login's session reaches an authenticated
                             page (anonymous denied), the page's own logout
                             request is sent on that session, and the SAME
                             pre-logout cookie still reaches the page -- the
                             server never invalidated it. The operator's
                             captured session is never sent to the logout.
  - session_expiry         -- token expiry (WSTG-SESS-07): the session
                             bearer JWT (the captured login's token, the
                             request's or a run identity's credential) has no
                             exp claim, so it never expires. Decode only: it
                             sends nothing and redacts every token value.

Credentials/usernames come from the captured request itself (a login/register
body), so no tester input is needed. All sends route through the safety gate and,
being POSTs, need validators.allow_mutating_replay. Precision is preserved with
matched controls in the fixture (rotating session / policy-enforcing register /
uniform error message), which this leg leaves un-confirmed.

Out of scope here (need an operator decision, see AUTH_LEGS_DECISIONS in
CURRENT_STATE): rate-limit absence (how many attempts constitute "no limit" vs the
gate's mutating-burst ceiling) and reset-token entropy (what entropy threshold /
sample size counts as "predictable").
"""
from __future__ import annotations
from harness import scope_lock

import json
import re
import secrets
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

from harness import global_throttle
from harness.control_outcome import CONTROL_HELD
from harness.intermediary_block import intermediary_block, throttled
from harness.models import Finding, HttpExchange
from harness.security import redact_session_ids_in_url
from harness import guardrails
from harness.safety_gate import GatedAsyncClient, SafetyGateBlocked
from .routing import LabelRule
from .base import Validator, ValidationResult
from . import effects as fx
from .auth_fixation_probes import (_cookie, _FixationProbesMixin, _observed_url_session_id,
                                   _url_session_id, _with_url_session_id, _without_url_session_id,
                                   SESSION_ID_IN_URL, URL_NOT_ADOPTED)
from .readiness import Ready, Refusal
# These helpers moved verbatim into sibling modules. The names below are what this
# module's own code reads, or what callers import from it.
from .auth_sequence_support import (
    _anonymous_denial, _authenticated_signal, _carrier_label, _carry, _credential_check_readiness,
    _CREDENTIAL_CHECKS, _encode, _EnumCase, _find_key,
    _identity_identifiers, _is_expiry_class, _is_logout_class, is_recovery_lookup_leg,
    _login_token, _logout_requests, _mask_echo, _MAX_TOKEN_READS, _MfaRun, _MFA_MARKERS, _parse_body, _PASS_KEYS,
    _PROTECTED_CANDIDATES, _query_identifier, RECOVERY_LOOKUP_SHAPE, _revocation_routes,
    _self_read_urls, _SESSION_COOKIE_RE, _session_cookies, _session_jwts, _shows_account,
    _token_carriers, _token_denial, _token_identifiers, _token_lifetime, _TOKEN_RESPONSE_HEADERS,
    _USER_KEYS, _WEAK_PASSWORD, _with_query_value,
)

# An ACCOUNT enumeration label ("User Enumeration", "enumeration of accounts"), never
# "Broken Object/Resource Enumeration": the engagement path routes it to this leg.
USER_ENUMERATION = re.compile(
    r"(?:user|username|account|email|login)s?[\s_-]*enumerat|enumerat\w*\s+(?:of\s+)?(?:user|account)",
    re.I)


@dataclass
class _LogoutRun:
    """One logout-invalidation check: the captured login, the record of its steps
    (raw_output), and what each step established for the next. One per call."""
    name: str
    exchange: HttpExchange
    steps: list[dict] = field(default_factory=list)
    method: str = ""
    fields: dict = field(default_factory=dict)
    login: Any = None
    fresh: dict = field(default_factory=dict)
    names: str = ""
    cookie: str = ""
    page: str = ""
    status_a: Any = None
    denial_a: str = ""
    page_resp: Any = None
    headers: dict = field(default_factory=dict)
    lo_method: str = ""
    lo_url: str = ""
    logout: Any = None
    fc: str = "session_timeout"

    def done(self, status, summary, evidence="", confidence=0.0, control_outcome=""):
        return ValidationResult(
            self.name, status, self.fc, confidence=confidence,
            summary=summary, evidence=evidence or summary, control_outcome=control_outcome,
            raw_output=json.dumps({"check": "logout_invalidation", "steps": self.steps}))


class AuthSequenceValidator(_FixationProbesMixin, Validator):
    name = "auth_sequence"
    unbound_checks = {
        "WSTG-ATHN-04": "generic authentication bypass has no exact bound procedure"}

    @classmethod
    def readiness(cls, q):
        if q.check_id == "WSTG-SESS-07":
            # Decodes the session JWTs the run already holds; sends nothing,
            # so it needs no mutating-replay permission, and no JWT means no case.
            if not _session_jwts(q.exchange, q.run_context):
                return Refusal("needs_prerequisite", "missing_credentials",
                               "no session JWT in the capture or the run's identities")
            q.mechanism = "auth.token_expiry"
            return Ready("decode-only token expiry check")
        if q.check_id in _CREDENTIAL_CHECKS:
            verdict = _credential_check_readiness(q)
            if verdict is not None:
                return verdict
        if q.writes_refused_by_run:
            return Refusal("policy_denied", "mutating_policy_denied",
                           "this procedure needs explicit mutating replay permission")
        return None
    # Engagement-path labels this leg confirms (validators/routing.py).
    engagement_labels = LabelRule(
        phrases=("session fixation", "session_fixation", "weak password", "weak_password",
                 "broken authentication", "broken_authentication", "2fa", "mfa", "two_factor",
                 "two-factor", "multi_factor", "second factor"),
        pattern=USER_ENUMERATION, extra=lambda low: _is_logout_class(low))
    finding_classes = {
        "session_fixation", "session fixation",
        "weak_password", "weak password", "weak password policy", "weak_password_policy",
        "username_enumeration", "username enumeration", "user enumeration", "user_enumeration",
        "account enumeration",
        "2fa_bypass", "2fa bypass", "mfa_bypass", "mfa bypass", "two_factor_bypass",
        "two-factor bypass", "multi_factor_bypass", "second factor bypass",
        "broken_authentication", "broken authentication", "authentication",
        "session_timeout", "session timeout", "logout_invalidation", "logout invalidation",
        "session not invalidated",
        "session_expiry", "session expiry", "token never expires", "missing exp claim",
        "no exp claim", "jwt without exp",
        SESSION_ID_IN_URL, "session id in url", "session id in the url", "session id exposed in the url",
        "exposed session variables", "session token in url",
    }
    active = True
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS})

    def __init__(self, *, allowed_hosts: list[str] | None = None, timeout: float = 10.0,
                 confirm_lookup: bool = True):
        self.allowed_hosts = allowed_hosts or []
        self.timeout = timeout
        # A GET lookup reached by the NEW recovery-lookup paths (the
        # shape leg, or the coverage drive's IDNT-04 GET cell) that discriminates a
        # run identity's account from an unknown one is a labelled LEAD until the
        # owner signs off (validators.auth_sequence.confirm_lookup). The older
        # agent-finding path (ed91ca34) keeps confirming, as before.
        self.confirm_lookup = bool(confirm_lookup)

    def _skip(self, why: str, fc="broken_authentication", guardrail=None) -> ValidationResult:
        return ValidationResult(self.name, "skipped", fc, summary=why,
                                guardrail=guardrail.to_dict() if guardrail else None)

    def _not(self, why: str, fc, control_outcome: str = "") -> ValidationResult:
        # "" (unknown) unless the caller observed the defence hold.
        return ValidationResult(self.name, "not_confirmed", fc, confidence=0.0,
                                summary=why, control_outcome=control_outcome)

    def applies(self, finding: Finding, exchange: HttpExchange) -> bool:
        if not super().applies(finding, exchange):
            return False
        if self._which_checks(finding.vulnerability_class, exchange) in (["expiry"], ["url_exposure"]):
            # Any exchange: the check decodes what the capture and the run hold.
            return True
        if self._which_checks(finding.vulnerability_class, exchange) == ["logout"]:
            # Any exchange: validate() mints its own throwaway login from a
            # captured login, or reports why it cannot without sending anything.
            return True
        if (exchange.method or "").upper() not in ("POST", "PUT"):
            # A lookup that takes the account identifier in its query (GET
            # ...?email=) can be an enumeration oracle; no other check reads a GET.
            return (self._which_checks(finding.vulnerability_class, exchange) == ["enum"]
                    and _query_identifier(exchange) is not None)
        fields, _ = _parse_body(exchange)
        return _find_key(fields, _PASS_KEYS) is not None or _find_key(fields, _USER_KEYS) is not None

    def _headers(self, exchange, extra: dict | None = None) -> dict:
        h = {k: v for k, v in (exchange.request_headers or {}).items()
             if k.lower() not in ("content-length", "host", "cookie")}
        h.setdefault("Content-Type", "application/json")
        if extra:
            h.update(extra)
        return h

    def _which_checks(self, vc: str, exchange: HttpExchange) -> list[str]:
        """Return the ordered list of sub-checks to run. For a specific class
        (e.g. "username_enumeration"), returns just that one. For a genuine
        generic label containing "authentication" (e.g. "broken_authentication",
        "Broken Authentication"), returns ALL applicable checks so we don't
        miss a confirmable finding just because the LLM used a vague label.

        Any OTHER unrecognized class returns NO checks. This matters because
        registry.ValidatorRegistry.for_finding / orchestrator_confirm.
        _validate_findings route a finding here not just by its own class but
        also, as a fallback, by substituting the bare PRODUCING-AGENT name
        ("auth") as a stand-in vulnerability_class when the finding's real
        class matches no validator directly. That fallback is reachable for
        ANY auth-family finding, including ones (e.g. cleartext_transmission)
        this validator has no check for at all. "auth" does not contain
        "authentication", so it correctly falls through to no-checks here
        instead of running an unrelated check and mislabelling its result as
        evidence for that unrelated claim -- the reproduced false-confirmation
        bug in REPORT_2026-10-15_decisive_reproducibility.md (6/30 findings
        per run carried a confirmed username-enumeration result that was
        evidence for a completely different claim)."""
        low = (vc or "").strip().lower()
        if _is_expiry_class(low):
            return ["expiry"]
        from harness.categories import canonicalize
        if canonicalize(low) == SESSION_ID_IN_URL or (
                low in self.finding_classes and ("url" in low or "exposed session" in low)):
            return ["url_exposure"]
        if "fixation" in low:
            return ["fixation"]
        if "weak" in low or "password polic" in low:
            return ["weak"]
        if "enum" in low:
            return ["enum"]
        if _is_logout_class(low):
            return ["logout"]
        if "2fa" in low or "mfa" in low or "two" in low or "multi" in low or "second factor" in low:
            return ["mfa"]
        if "authentication" not in low:
            return []
        if (exchange.method or "").upper() not in ("POST", "PUT"):
            # A read is no login: only an identifier-in-query lookup is checked.
            return ["enum"] if _query_identifier(exchange) is not None else []
        path = urlsplit(exchange.url).path.lower()
        fields, _ = _parse_body(exchange)
        checks = []
        is_register = "regist" in path or "signup" in path or "sign-up" in path
        if is_register:
            checks.append("weak")
        else:
            checks.append("fixation")
            if _find_key(fields, _USER_KEYS):
                checks.append("enum")
            # A password present + a login (not register) flow may gate a 2nd factor.
            if _find_key(fields, _PASS_KEYS):
                checks.append("mfa")
        return checks

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        host = urlsplit(exchange.url).hostname or ""
        if self.allowed_hosts and not scope_lock.host_in_scope(exchange.url, self.allowed_hosts):
            return self._skip(f"host {host!r} out of scope",
                              guardrail=guardrails.make("scope", reason="host out of scope"))
        checks = self._which_checks(finding.vulnerability_class, exchange)
        if checks == ["expiry"]:
            # Decode only: no send, so no mutating-replay permission is needed.
            return self._check_token_expiry(exchange)
        if not self.run_context.gate.config.allow_mutating_replay:
            return self._skip("auth-mechanism probes send POSTs; need validators.allow_mutating_replay",
                              guardrail=guardrails.make("mutating_replay_off", reason="probes send POSTs"))
        if not checks:
            return self._skip(
                "no auth_sequence check applies to this finding's class",
                finding.vulnerability_class or "broken_authentication")
        last_result = None
        try:
            for check in checks:
                if check == "fixation":
                    result = await self._check_session_fixation(exchange)
                elif check == "weak":
                    result = await self._check_weak_password(exchange)
                elif check == "mfa":
                    result = await self._check_mfa_bypass(exchange)
                elif check == "logout":
                    result = await self._check_logout_invalidation(exchange)
                elif check == "url_exposure":
                    result = await self._check_url_exposure(exchange)
                else:
                    result = await self._check_username_enum(
                        exchange, new_lookup_leg=is_recovery_lookup_leg(finding))
                if result.confirmed:
                    return result
                last_result = result
        except SafetyGateBlocked as e:
            return self._skip("mutating auth replay not authorized (validators.allow_mutating_replay)",
                              guardrail=guardrails.from_authorization(e.decision))
        except httpx.HTTPError as e:
            return self._skip(f"request failed: {e.__class__.__name__}")
        return last_result or self._not("no auth-mechanism issue confirmed", "broken_authentication")

    async def _send(self, client, method, url, headers, body):
        await global_throttle.acquire(self.run_context)
        return await client.request(method, url, headers=headers or None, content=body or None)

    # --- session fixation -----------------------------------------------------
    async def _check_session_fixation(self, exchange) -> ValidationResult:
        """A pre-login cookie that was not rotated is only a candidate. The
        login must succeed, and the fixed identifier ALONE (no other cookie, no
        captured credential header) must then reach an authenticated page that
        an anonymous request is denied (E3: a healthy denial, not a 5xx or a
        timeout) -- the planted id is now a logged-in session. A rotation alone
        refutes nothing (a2): F1 replays the OLD id on a page the NEW id is shown
        to reach, F2 logs in with a made-up id per session cookie, and a URL
        session id gets the same adoption test (auth_fixation_probes)."""
        fc = "session_fixation"
        method = (exchange.method or "POST").upper()
        async with GatedAsyncClient(self.run_context.gate, self.name, run_context=self.run_context,
                                    timeout=self.timeout,
                                    follow_redirects=False, verify=False) as client:
            # 1. establish a pre-auth session by hitting the origin root.
            root = f"{urlsplit(exchange.url).scheme}://{urlsplit(exchange.url).netloc}/"
            try:
                pre = await self._send(client, "GET", root, self._headers(exchange), None)
            except httpx.HTTPError:
                pre = None
            pre_cookies = _session_cookies(pre.headers.get_list("set-cookie")) if pre is not None else {}
            # 2. log in, presenting the pre-auth session cookie if we got one.
            extra = {}
            if pre_cookies:
                extra["Cookie"] = "; ".join(f"{n}={v}" for n, v in pre_cookies.items())
            resp = await self._send(client, method, exchange.url, self._headers(exchange, extra),
                                    exchange.request_body)
            post_cookies = _session_cookies(resp.headers.get_list("set-cookie"))
        url_sid = _observed_url_session_id(
            exchange.url, urljoin(exchange.url, resp.headers.get("location") or ""),
            urljoin(exchange.url, (exchange.response_headers or {}).get("Location")
                    or (exchange.response_headers or {}).get("location") or ""))
        if not pre_cookies and not post_cookies:
            if url_sid is not None and resp.status_code < 400:
                return await self._probe_url_adoption(exchange, method, url_sid)
            minted = _login_token(resp) if resp.status_code < 400 else None
            if minted is None:
                return self._not("no session cookie issued (token-based auth?) -- fixation N/A", fc)
            where, token = minted
            # A token the client already held before logging in -- in the
            # captured login's own credential headers or handed out by the
            # pre-login page -- that the login returns unchanged is the token
            # analogue of an unrotated session id.
            from harness.security import is_identity_credential_header
            held = " ".join(v for k, v in (exchange.request_headers or {}).items()
                            if is_identity_credential_header(k))
            if pre is not None:
                held += " " + (pre.text or "")[:200000] + " " + " ".join(
                    v for k, v in pre.headers.items() if k.lower() in _TOKEN_RESPONSE_HEADERS)
            if token in held:
                return self._candidate(
                    f"the login returned, in {where}, the same token the client presented or was "
                    f"given before authenticating",
                    f"Login answered HTTP {resp.status_code} with no session cookie; its token equals "
                    f"one the client held before the login (value redacted), so a planted pre-login "
                    f"token may become the logged-in one. Not confirmed: whether that token alone "
                    f"reaches an authenticated read was not shown.")
            return self._not(
                f"no session cookie: the login mints a bearer token in {where} (HTTP "
                f"{resp.status_code}); a token created by the login itself cannot be planted "
                f"beforehand -- session fixation N/A", fc)
        # Pre-auth cookies that survive login: re-issued unchanged, or not replaced.
        fixed = {n: v for n, v in pre_cookies.items() if post_cookies.get(n, v) == v}
        if not fixed and resp.status_code >= 400:
            return self._not("session id rotated on login (no fixation)", fc)
        names = ", ".join(sorted(fixed))
        if resp.status_code >= 400:
            return self._candidate(
                f"pre-login session cookie ({names}) was not rotated, but the login itself failed "
                f"(HTTP {resp.status_code})",
                f"No authenticated session was established, so an unrotated pre-login id proves "
                f"nothing about fixation. Retry with working credentials.")
        # every probe that can run runs, and only a probe that saw its
        # control hold refutes (a2). An unrotated id, the old id after a rotation,
        # F2 (a client-chosen id presented at login) and a URL-carried id.
        results = []
        if fixed:
            results.append(await self._unrotated_id_result(exchange, resp, fixed))
        elif pre_cookies:
            results.append(await self._probe_old_id(exchange, resp, pre_cookies, post_cookies))
        if results and results[0].confirmed:
            return results[0]
        if post_cookies:  # F2 runs only when the login itself sets a session cookie
            issued = set(pre_cookies.values()) | set(post_cookies.values())
            results.append(await self._probe_adoption(exchange, method, post_cookies, issued))
        if url_sid is not None and not results[-1].confirmed:
            results.append(await self._probe_url_adoption(exchange, method, url_sid))
        return self._combine_fixation(results)

    def _combine_fixation(self, results: list) -> ValidationResult:
        """Confirm if any probe confirmed; held only when every probe that ran held;
        otherwise the most informative result that did not hold (a candidate first). A URL
        id the login did not adopt (URL_NOT_ADOPTED) counts toward neither (owner answer 5)."""
        for r in results:
            if r.confirmed:
                return r
        counted = [r for r in results if r.raw_output != URL_NOT_ADOPTED]
        if not counted:
            return results[0]
        if all(r.control_outcome == CONTROL_HELD for r in counted):
            return ValidationResult(
                self.name, "not_confirmed", "session_fixation", confidence=0.0,
                summary="; ".join(r.summary.rstrip(".") for r in results) + ".",
                evidence=" ".join(r.evidence for r in results if r.evidence),
                control_outcome=CONTROL_HELD)
        for status in ("inconclusive", "not_confirmed"):
            for r in counted:
                if r.status == status and r.control_outcome != CONTROL_HELD:
                    return r
        return next(r for r in counted if r.control_outcome != CONTROL_HELD)

    def _fixation_outcome(self, status: str, summary: str, evidence: str = "", *, held: bool = False,
                          artifacts: dict | None = None, raw_output: str = "") -> ValidationResult:
        """The one place a fixation probe's verdict, and its held control, is built."""
        result = ValidationResult(
            self.name, status, "session_fixation", confidence={"confirmed": 0.9}.get(status, 0.0), summary=summary, evidence=evidence or summary,
            control_outcome=CONTROL_HELD if held and status == "not_confirmed" else "",
            raw_output=raw_output)
        return result.with_artifacts(**artifacts) if artifacts else result

    def _url_exposure_outcome(self, status: str, summary: str, evidence: str = "", *,
                              artifacts: dict | None = None) -> ValidationResult:
        """A session_id_in_url verdict (WSTG-SESS-04, low): confirmed, or an observation that is
        never a negative (no held control, status inconclusive)."""
        confirmed = status == "confirmed"
        result = ValidationResult(
            self.name, status, SESSION_ID_IN_URL, confidence=0.85 if confirmed else 0.3, summary=summary + ("" if summary.endswith(".") else "."),
            evidence=evidence or summary, severity="low", observation=not confirmed,
            mechanism_classes=(SESSION_ID_IN_URL,), raw_output=json.dumps(
                {"check": "url_exposure", "cwe": "CWE-598", "wstg": "WSTG-SESS-04"}))
        return result.with_artifacts(**artifacts) if artifacts else result

    async def _check_url_exposure(self, exchange) -> ValidationResult:
        """WSTG-SESS-04 (owner answer 5). The URL id comes from a fresh replay of a captured
        login (its redirect, else its URL), or from the capture itself (its URL, else its
        response's Location). GETs only after that one login; see _probe_url_exposure."""
        method = (exchange.method or "GET").upper()
        fields, _ = _parse_body(exchange)
        captured_loc = (exchange.response_headers or {}).get("Location") or (
            exchange.response_headers or {}).get("location") or ""
        first = captured_loc or (exchange.url if method in ("GET", "HEAD") else "")
        login_resp = httpx.Response(200, headers={"location": first} if first else {})
        via = "the captured request"
        sid = _observed_url_session_id(exchange.url, urljoin(exchange.url, captured_loc))
        if method in ("POST", "PUT") and _find_key(fields, _PASS_KEYS):
            resp = await self._send_alone(method, exchange.url, self._headers(exchange),
                                          exchange.request_body)
            live = _url_session_id(urljoin(exchange.url, resp.headers.get("location") or ""))
            if resp.status_code < 400 and live is not None:
                sid, login_resp, via = live, resp, "issued by a fresh replay of the captured login"
        if sid is None:
            return self._skip("no session id in the URL of the capture or its login redirect: "
                              "nothing to test for WSTG-SESS-04", SESSION_ID_IN_URL)
        return await self._probe_url_exposure(exchange, sid, login_resp, via)

    async def _send_alone(self, method, url, headers, body=None):
        """One request in a fresh gated client, so no cookie jar carries over."""
        async with GatedAsyncClient(self.run_context.gate, self.name, run_context=self.run_context, timeout=self.timeout,
                                    follow_redirects=False, verify=False) as client:
            return await self._send(client, method, url, headers, body)

    def _candidate(self, why: str, evidence: str, fc: str = "session_fixation") -> ValidationResult:
        return ValidationResult(self.name, "inconclusive", fc, confidence=0.4,
                                summary=f"Candidate only, not confirmed: {why}.", evidence=evidence)

    async def _fixed_id_authenticates(self, exchange, login_resp, fixed: dict, url_id=None
                                      ) -> tuple[tuple | None, str]:
        """GET-only proof that the fixed cookie(s) carry the login: the login's
        same-origin redirect target, then common account pages, each fetched in
        a fresh client with only the fixed cookie, and an anonymous control.
        Returns ((url, status, denial, fixed-id response, anonymous response), "")
        on proof, else (None, why the first failed anonymous control did not
        count, or ""). `url_id` (UrlSessionId, value) carries the id in each
        target's URL instead (the anonymous control and the returned url drop it)."""
        fields, _ = _parse_body(exchange)
        ukey = _find_key(fields, _USER_KEYS)
        username = str(fields.get(ukey) or "").strip().lower() if ukey else ""
        p = urlsplit(exchange.url)
        origin = f"{p.scheme}://{p.netloc}"
        targets = []
        loc = login_resp.headers.get("location") or ""
        if loc:
            target = urljoin(exchange.url, loc)
            if urlsplit(target).netloc == p.netloc and urlsplit(target).scheme == p.scheme:
                targets.append(target)
        targets += [origin + path for path in _PROTECTED_CANDIDATES]
        headers = self._page_headers(exchange)

        def authed(status, body):
            return _authenticated_signal(status, body, username)

        seen, failed = set(), ""
        for url in targets:
            if url_id is not None:
                url = _without_url_session_id(url, url_id[0])
            if url in seen:
                continue
            seen.add(url)
            probe = url if url_id is None else _with_url_session_id(url, *url_id)
            id_headers = dict(headers, Cookie=_cookie(fixed)) if fixed else dict(headers)
            try:
                got = await self._send_alone("GET", probe, id_headers)
            except httpx.HTTPError:
                continue
            if not authed(got.status_code, got.text):
                continue
            # E3: a timeout or an HTTP 500 is not the anonymous request being
            # denied. Only a completed, interpretable denial shows the page needs
            # the session.
            try:
                anon_got = await self._send_alone("GET", url, dict(headers))
            except httpx.HTTPError as e:
                failed = failed or (f"the anonymous control GET {redact_session_ids_in_url(url)} "
                                    f"failed ({type(e).__name__})")
                continue
            if authed(anon_got.status_code, anon_got.text):
                continue  # the same page with no session: public, not the fixed id
            denial = _anonymous_denial(anon_got.status_code, anon_got.text or "",
                                       anon_got.headers.get("location") or "")
            if denial:
                return (url, got.status_code, denial, got, anon_got), ""
            failed = failed or (
                f"the anonymous control GET {redact_session_ids_in_url(url)} answered HTTP "
                f"{anon_got.status_code}, which is not an "
                f"authorization denial (only 401/403, a redirect to a login page or a login page is)")
        return None, failed

    def _page_headers(self, exchange) -> dict:
        """Captured headers for a GET of an account page: no credential header
        (the session under test is supplied explicitly) and no Content-Type."""
        from harness.missing_auth_probe import _AUTH_HEADERS
        return {k: v for k, v in self._headers(exchange).items()
                if k.lower() not in _AUTH_HEADERS and k.lower() != "content-type"}

    # --- token expiry (session_expiry, WSTG-SESS-07) ---------------------------
    def _check_token_expiry(self, exchange) -> ValidationResult:
        """Owner decision 2026-11-19: a session bearer JWT with no exp
        claim confirms as its own finding. The JWTs read are the session tokens
        the run already holds: the captured login response's token, the captured
        request's credential headers, and the run identities' credential headers.
        Nothing is sent. Evidence names where each token was found and its claim
        names, never a token or claim value."""
        fc = "session_expiry"
        found = _session_jwts(exchange, self.run_context, identities=True)
        if not found:
            return ValidationResult(
                self.name, "skipped", fc,
                summary="Token expiry not tested: the capture and the run's identities hold no "
                        "session JWT (an opaque token's lifetime is not visible). Nothing was "
                        "sent.")
        # A token the captured exchange holds first -- that exchange is the
        # proof's one artifact -- then a run identity's.
        lasting = sorted(((where, shape, source) for where, _c, never, shape, source in found if never),
                         key=lambda row: row[2] == "identity")
        rows = "; ".join(f"{where}: claims {', '.join(claims) or '(none)'}"
                         for where, claims, *_rest in found[:4])
        if lasting:
            where, shape, source = lasting[0]
            result = ValidationResult(
                self.name, "confirmed", fc, confidence=0.85,
                summary=(f"Session token never expires: {where} is a JWT with no exp claim "
                         f"(token shape {shape}: issuer and claim names, hashed)."),
                evidence=f"Decoded {len(found)} session JWT(s) the run holds ({rows}). "
                         f"{len(lasting)} of them carry no exp claim, so the server issues a "
                         f"session token that stays valid until its signing key changes. "
                         f"Decoded only; nothing was sent. Token values redacted.",
                raw_output=json.dumps({"check": "token_expiry",
                                       "tokens": [{"where": w, "claims": c, "exp": not n, "shape": s}
                                                  for w, c, n, s, _src in found]}),
                mechanism_classes=(fc,))
            if source != "identity":
                return result.with_artifacts(attack=self._captured_artifact(exchange, shape) or None)
            return result
        return ValidationResult(
            self.name, "not_confirmed", fc, confidence=0.0,
            summary=f"Session token expires: every session JWT the run holds ({len(found)}) "
                    f"carries an exp claim.",
            evidence=f"Decoded {rows}. Decoded only; nothing was sent. Token values redacted.")

    def _captured_artifact(self, exchange, shape: str) -> str:
        """The captured exchange that holds the token, recorded once under
        the case as an OBSERVATION (it was read, not sent), redacted, with this
        check's proof shape. "" outside a run with a case scope."""
        from harness import security
        from harness.tool_artifacts import case_run, record_tool_exchange
        rc, case_ref = case_run(self.run_context)
        if rc is None:
            return ""
        return record_tool_exchange(
            rc, case_ref, tool="captured.exchange", url=exchange.url,
            request={"method": exchange.method, "url": security.redact_secrets_in_url(exchange.url),
                     "headers": security.redact_headers(dict(exchange.request_headers or {})),
                     "body": security.redact_secrets_in_body(exchange.request_body)},
            response={"status": exchange.response_status,
                      "headers": security.redact_headers(dict(exchange.response_headers or {})),
                      "body": security.redact_secrets_in_body(exchange.response_body)},
            complete=True, observation=True,
            known_values=tuple((exchange.request_headers or {}).values()),
            extra={"proof_shape": "captured_observation", "check": "token_expiry",
                   "token_shape": shape})

    # --- logout invalidation (session_timeout, WSTG-SESS-06) ------------------
    async def _check_logout_invalidation(self, exchange) -> ValidationResult:
        """A logout that only clears the cookie client-side leaves the session
        valid on the server. Proof, all on a FRESH throwaway login (the
        operator's captured session is never sent, so the tester is not logged
        out): (a) the fresh session alone reaches an authenticated page that an
        anonymous request is denied; (b) the page's own logout request is sent
        on that session; (c) the same pre-logout cookie(s) are replayed against
        the page. Confirmed only when (a) held and (c) still shows the
        authenticated signal; (c) denied or redirected to login is the negative.
        Every send goes through the gate; validate() already requires
        validators.allow_mutating_replay, which covers the logout even as a GET.
        Idle/absolute timeout (WSTG-SESS-07) needs long waits: out of scope.
        A driver over _logout_login, _logout_page, _logout_send and _logout_replay."""
        run = _LogoutRun(self.name, exchange)
        run.method = (exchange.method or "").upper()
        run.fields, _ = _parse_body(exchange)
        if run.method not in ("POST", "PUT") or not (_find_key(run.fields, _PASS_KEYS)
                                                    and _find_key(run.fields, _USER_KEYS)):
            run.steps.append({"step": "fresh_session", "status": "unavailable"})
            return run.done("skipped",
                            "Logout invalidation not tested: no captured login to mint a fresh throwaway "
                            "session, and the captured session is never sent to a logout (that would log "
                            "the tester out). Nothing was sent.",
                            f"The finding's exchange ({run.method or '?'} {urlsplit(exchange.url).path}) is not a "
                            f"username+password login. Re-run on the captured login request.")
        ended = await self._logout_login(run)
        if ended is None:
            ended = await self._logout_page(run)
        if ended is None:
            ended = await self._logout_send(run)
        if ended is None:
            ended = await self._logout_replay(run)
        return ended

    async def _logout_login(self, run: "_LogoutRun") -> ValidationResult | None:
        """1. Fresh throwaway login (_headers never forwards the captured Cookie).
        A login that minted a bearer token and no cookie goes to _token_logout."""
        exchange = run.exchange
        async with GatedAsyncClient(self.run_context.gate, self.name, run_context=self.run_context,
                                    timeout=self.timeout,
                                    follow_redirects=False, verify=False) as client:
            body = await self._refresh_login_body(client, exchange)
            login = run.login = await self._send(client, run.method, exchange.url, self._headers(exchange), body)
        fresh = run.fresh = _session_cookies(login.headers.get_list("set-cookie"))
        run.steps.append({"step": "fresh_login", "status": login.status_code, "cookies": sorted(fresh)})
        if login.status_code < 400 and not fresh:
            minted = _login_token(login)
            if minted is not None:
                run.steps[-1]["token"] = minted[0]
                return await self._token_logout(exchange, login, minted, run.steps, run.done)
        if login.status_code >= 400 or not fresh:
            return run.done("inconclusive",
                            "Logout invalidation not tested: the fresh login issued no session cookie "
                            f"(HTTP {login.status_code}), so there is no throwaway session to log out. "
                            "Nothing was sent to a logout.")
        run.names = ", ".join(sorted(fresh))
        run.cookie = "; ".join(f"{n}={v}" for n, v in fresh.items())
        return None

    async def _logout_page(self, run: "_LogoutRun") -> ValidationResult | None:
        """2. (a) The fresh session reaches an authenticated page; anonymous is denied."""
        proof, failed = await self._fixed_id_authenticates(run.exchange, run.login, run.fresh)
        if proof is None:
            run.steps.append({"step": "authenticated_before_logout", "status": "unproven"})
            return run.done("inconclusive",
                            f"Logout invalidation not tested: the fresh session ({run.names}) reached no "
                            f"authenticated page that an anonymous request is denied"
                            + (f" ({failed})" if failed else "") + ". Nothing was sent to a logout.")
        # The proven page's response carries the logout control step 3 reads.
        run.page, run.status_a, run.denial_a, run.page_resp, _anon = proof
        run.steps.append({"step": "authenticated_before_logout", "url": run.page, "status": run.status_a,
                          "anonymous": run.denial_a})
        return None

    async def _logout_send(self, run: "_LogoutRun") -> ValidationResult | None:
        """3. The logout request the page (or the captured login response) offers;
        4. (b) log the FRESH session out with it."""
        exchange, page = run.exchange, run.page
        offered = (_logout_requests(run.page_resp.text or "", page)
                   or _logout_requests(exchange.response_body or "", exchange.url))
        if not offered:
            run.steps.append({"step": "logout_request", "status": "not_found"})
            return run.done("inconclusive",
                            f"Logout invalidation not tested: {urlsplit(page).path} offers no same-origin "
                            f"logout link or form, and no logout path is guessed. Nothing was sent to a "
                            f"logout.")
        lo_method, lo_url, lo_body = offered[0]
        run.lo_method, run.lo_url = lo_method, lo_url
        headers = run.headers = self._page_headers(exchange)
        lo_headers = dict(headers, Cookie=run.cookie)
        if lo_body is not None:
            lo_headers["Content-Type"] = "application/x-www-form-urlencoded"
        async with GatedAsyncClient(self.run_context.gate, self.name, run_context=self.run_context,
                                    timeout=self.timeout,
                                    follow_redirects=False, verify=False) as lo_client:
            logout = run.logout = await self._send(lo_client, lo_method, lo_url, lo_headers, lo_body)
        run.steps.append({"step": "logout", "method": lo_method, "url": lo_url,
                          "status": logout.status_code})
        if logout.status_code >= 400:
            return run.done("inconclusive",
                            f"Logout invalidation not tested: {lo_method} {urlsplit(lo_url).path} answered "
                            f"HTTP {logout.status_code}, so the logout itself did not complete.")
        if 200 <= logout.status_code < 300 and _logout_requests(logout.text or "", lo_url):
            return run.done("inconclusive",
                            f"Logout invalidation not tested: {lo_method} {urlsplit(lo_url).path} answered "
                            f"with another logout control (a confirmation step?), so the logout is not "
                            f"shown to have run.")
        return None

    async def _logout_replay(self, run: "_LogoutRun") -> ValidationResult:
        """5. (c) Replay the authenticated request with the same pre-logout cookie(s)."""
        page, names, lo_method, lo_url = run.page, run.names, run.lo_method, run.lo_url
        status_a, denial_a, logout, fields, done = run.status_a, run.denial_a, run.logout, run.fields, run.done
        async with GatedAsyncClient(self.run_context.gate, self.name, run_context=self.run_context,
                                    timeout=self.timeout,
                                    follow_redirects=False, verify=False) as replay_client:
            after = await self._send(replay_client, "GET", page, dict(run.headers, Cookie=run.cookie), None)
        ukey = _find_key(fields, _USER_KEYS)
        username = str(fields.get(ukey) or "").strip().lower() if ukey else ""
        authed_after = _authenticated_signal(after.status_code, after.text or "", username)
        run.steps.append({"step": "replay_after_logout", "url": page, "status": after.status_code,
                          "authenticated": authed_after})
        if authed_after:
            return done(
                "confirmed",
                f"Logout invalidation missing: the pre-logout {names} still reaches the authenticated "
                f"{urlsplit(page).path} after {lo_method} {urlsplit(lo_url).path}.",
                f"A fresh login's {names} alone reached {page} (HTTP {status_a}, a logout control or "
                f"the account's username) while the same request with no session was denied "
                f"({denial_a}). After {lo_method} {lo_url} on that session (HTTP {logout.status_code}), "
                f"replaying {page} with the same pre-logout cookie still returned the authenticated "
                f"page (HTTP {after.status_code}): logout does not invalidate the session server-side.",
                confidence=0.9)
        denial_c = _anonymous_denial(after.status_code, after.text or "",
                                     after.headers.get("location") or "")
        if denial_c:
            # Held -- the same session was seen authenticated before the
            # logout (the positive control above) and denied after it.
            return done("not_confirmed",
                        f"Session invalidated on logout: after {lo_method} {urlsplit(lo_url).path} the "
                        f"pre-logout {names} is denied ({denial_c}).",
                        control_outcome=CONTROL_HELD)
        return done("inconclusive",
                    f"Logout invalidation unproven: after {lo_method} {urlsplit(lo_url).path} the replay "
                    f"of {urlsplit(page).path} answered HTTP {after.status_code}, which neither shows the "
                    f"authenticated page nor denies the session.")

    async def _token_read(self, exchange, token, carriers, identifiers, headers):
        """The first read of the caller's own account that the fresh token alone
        authorizes while an anonymous request is denied:
        ((url, carrier, token read, anonymous read, denial), "") or (None, why the
        first anonymous control did not count, or ""). GET-only, at most
        _MAX_TOKEN_READS token sends."""
        sends, failed = 0, ""
        for url in _self_read_urls(exchange, self.run_context):
            for carrier in carriers:
                if sends >= _MAX_TOKEN_READS:
                    return None, failed
                sends += 1
                async with GatedAsyncClient(self.run_context.gate, self.name, run_context=self.run_context,
                                    timeout=self.timeout,
                                            follow_redirects=False, verify=False) as client:
                    try:
                        got = await self._send(client, "GET", url, _carry(headers, carrier, token), None)
                    except httpx.HTTPError:
                        got = None
                if got is None or got.status_code in (404, 405, 410) or got.status_code >= 500:
                    break  # no such read here; another carrier would not change that
                if not _shows_account(got, identifiers):
                    continue
                async with GatedAsyncClient(self.run_context.gate, self.name, run_context=self.run_context,
                                    timeout=self.timeout,
                                            follow_redirects=False, verify=False) as anon:
                    try:
                        anon_got = await self._send(anon, "GET", url, dict(headers), None)
                    except httpx.HTTPError as e:
                        failed = failed or f"the anonymous control GET {url} failed ({type(e).__name__})"
                        break
                denial = _token_denial(anon_got, identifiers)
                if denial:
                    return (url, carrier, got, anon_got, denial), ""
                blocker = intermediary_block(anon_got.text or "")
                failed = failed or (
                    f"the anonymous control GET {urlsplit(url).path} answered HTTP "
                    f"{anon_got.status_code}"
                    + (f" with an intermediary's block page ({blocker}), not the application's answer,"
                       if blocker else "")
                    + ", which is not a denial of the account read")
                break
        return None, failed

    async def _token_logout(self, exchange, login, minted, steps, done) -> ValidationResult:
        """WSTG-SESS-06 for a bearer-token session (the login set no cookie but
        returned a token). On the FRESH token only: (a) it alone reads the
        caller's own account while an anonymous request is denied; (b) a
        server-side logout/revocation route the run observed is called with it;
        (c) the same token replays the read. Confirmed when (c) still shows the
        account, the negative when (c) is denied. When the run observed no such
        route the token is reported as a lead with its lifetime: a logout that
        only discards the token in the client cannot revoke it, but that absence
        was not proven, so it is never confirmed."""
        where, token = minted
        lifetime, never_expires = _token_lifetime(token)
        fields, _ = _parse_body(exchange)
        ukey = _find_key(fields, _USER_KEYS)
        identifiers = ({str(fields.get(ukey) or "").strip().lower()} if ukey else set())
        identifiers = {i for i in identifiers | _token_identifiers(token) if len(i) >= 3}
        ctx = self.run_context
        carriers = _token_carriers(ctx, exchange)
        headers = self._page_headers(exchange)
        found, failed = await self._token_read(exchange, token, carriers, identifiers, headers)
        if found is None:
            steps.append({"step": "authenticated_before_logout", "status": "unproven"})
            return done("inconclusive",
                        f"Logout invalidation not tested: the fresh login's bearer token ({where}) "
                        f"authorized no read of the account that an anonymous request is denied"
                        + (f" ({failed})" if failed else "") + ". Nothing was sent to a logout.")
        page, carrier, read, anon, denial = found
        path = urlsplit(page).path
        steps.append({"step": "authenticated_before_logout", "url": page, "status": read.status_code,
                      "carrier": _carrier_label(carrier), "anonymous": denial})
        routes = _revocation_routes([(login.text or "", exchange.url), (read.text or "", page),
                                     (exchange.response_body or "", exchange.url)], exchange, ctx)
        if not routes:
            steps.append({"step": "logout_request", "status": "not_found"})
            return done(
                "inconclusive",
                f"Logout invalidation lead, not confirmed: the login issues a bearer token "
                f"({lifetime}) that alone authorizes {path}, and the run observed no server-side "
                f"logout or token-revocation route, so a logout can only discard the token in the "
                f"client while the server keeps accepting it.",
                f"A fresh login (HTTP {login.status_code}) returned a token in {where} and set no "
                f"session cookie. Sent as {_carrier_label(carrier)} it reads {page} (HTTP "
                f"{read.status_code}, naming the account) while the same request without it got "
                f"{denial}. No logout form or link, no logout/revocation path in a response and no "
                f"logout/revocation API call by the crawled app was observed; no logout path is "
                f"guessed, so nothing was sent to one. Token lifetime: {lifetime}. To confirm, "
                f"capture the app's logout request (or name its revocation endpoint) and re-run: "
                f"this leg logs a fresh token out through it and replays {path}. Token value "
                f"redacted." + (" A token with no exp claim is also its own finding "
                                "(session_expiry, WSTG-SESS-07)." if never_expires else ""),
                confidence=0.5 if never_expires else 0.4)
        lo_method, lo_url, lo_body, lo_where = routes[0]
        lo_path = urlsplit(lo_url).path
        lo_headers = _carry(headers, carrier, token)
        if lo_body is not None:
            lo_headers["Content-Type"] = "application/x-www-form-urlencoded"
        async with GatedAsyncClient(self.run_context.gate, self.name, run_context=self.run_context,
                                    timeout=self.timeout,
                                    follow_redirects=False, verify=False) as lo_client:
            logout = await self._send(lo_client, lo_method, lo_url, lo_headers, lo_body)
        steps.append({"step": "logout", "method": lo_method, "url": lo_url, "source": lo_where,
                      "status": logout.status_code})
        if logout.status_code >= 400:
            return done("inconclusive",
                        f"Logout invalidation not tested: {lo_method} {lo_path} ({lo_where}) answered "
                        f"HTTP {logout.status_code}, so the logout itself did not complete.")
        async with GatedAsyncClient(self.run_context.gate, self.name, run_context=self.run_context,
                                    timeout=self.timeout,
                                    follow_redirects=False, verify=False) as replay_client:
            after = await self._send(replay_client, "GET", page, _carry(headers, carrier, token), None)
        still = _shows_account(after, identifiers)
        steps.append({"step": "replay_after_logout", "url": page, "status": after.status_code,
                      "authenticated": still})
        if still:
            return done(
                "confirmed",
                f"Logout invalidation missing: the pre-logout bearer token still authorizes {path} "
                f"after {lo_method} {lo_path}.",
                f"A fresh login's token ({where}; {lifetime}) sent as {_carrier_label(carrier)} read "
                f"{page} (HTTP {read.status_code}, naming the account) while the same request without "
                f"it got {denial}. After {lo_method} {lo_url} ({lo_where}) with that token (HTTP "
                f"{logout.status_code}), replaying {page} with the same token still returned the "
                f"account (HTTP {after.status_code}): the logout does not revoke the token "
                f"server-side. Token value redacted.",
                confidence=0.9).with_artifacts(baseline=read, attack=after, controls=[anon])
        revoked = _token_denial(after, identifiers)
        if revoked:
            # Held -- the token read the account before the logout and is
            # denied after it.
            return done("not_confirmed",
                        f"Token revoked on logout: after {lo_method} {lo_path} the pre-logout bearer "
                        f"token is denied at {path} ({revoked}).",
                        control_outcome=CONTROL_HELD)
        return done("inconclusive",
                    f"Logout invalidation unproven: after {lo_method} {lo_path} the replay of {path} "
                    f"answered HTTP {after.status_code}, which neither shows the account nor denies "
                    f"the token.")

    # --- 2FA / MFA bypass -----------------------------------------------------
    async def _check_mfa_bypass(self, exchange) -> ValidationResult:
        """A step-1 (username+password) login that lands on a SECOND-factor step but
        whose resulting session already reaches a protected resource -- the 2nd factor
        is not enforced on the session. Confirmation is safe (GET-only reads): the
        protected page is reachable with the partial session yet denied with none
        (a healthy denial, as for session fixation; never a redirect to the 2FA step).
        Control (enforcing MFA): the protected page redirects back to the 2FA step,
        so it is non-substantive and this stays un-confirmed. A driver over
        _mfa_step_one, _mfa_probe and _mfa_anon_control, on one client."""
        fc = "2fa_bypass"
        fields, _ = _parse_body(exchange)
        ukey = _find_key(fields, _USER_KEYS)
        p = urlsplit(exchange.url)
        run = _MfaRun(fc, exchange, (exchange.method or "POST").upper(),
                      str(fields.get(ukey) or "").strip() if ukey else "", f"{p.scheme}://{p.netloc}")
        async with GatedAsyncClient(self.run_context.gate, self.name, run_context=self.run_context,
                                    timeout=self.timeout,
                                    follow_redirects=False, verify=False) as client:
            if not await self._mfa_step_one(run, client):
                return self._not("login did not present a second authentication factor; MFA-bypass N/A", fc)
            # Step 2 (the 2FA code) is DELIBERATELY skipped. Probe protected resources
            # with the partial, step-1-only session.
            candidates = ([f"/my-account?id={run.username}"] if run.username else []) + list(_PROTECTED_CANDIDATES)
            for path in dict.fromkeys(candidates):
                confirmed = await self._mfa_probe(run, client, path)
                if confirmed is not None:
                    return confirmed
        if run.unproven:
            return self._candidate("a page is reachable before the second factor, but the "
                                   "anonymous control did not deny it", run.unproven, fc)
        return self._not("no protected resource reachable before the second factor", fc)

    async def _mfa_step_one(self, run: "_MfaRun", client) -> bool:
        """Step 1: submit username + password; True when the login lands on a
        second-factor step (its redirect, or the page it redirects to)."""
        exchange = run.exchange
        # A CSRF-bound login needs a token
        # minted in THIS session, so refresh it from the login page first (the
        # captured token is bound to the crawl's session). The client's jar then
        # carries the matching session cookie into the POST.
        body = await self._refresh_login_body(client, exchange)
        resp = run.resp = await self._send(client, run.method, exchange.url, self._headers(exchange), body)
        loc = resp.headers.get("location", "") or ""
        at_mfa = bool(_MFA_MARKERS.search(loc))
        if not at_mfa and loc:
            origin = run.origin
            nxt = loc if loc.startswith("http") else (origin + loc if loc.startswith("/") else None)
            if nxt:
                try:
                    page = await self._send(client, "GET", nxt, self._headers(exchange), None)
                    at_mfa = bool(_MFA_MARKERS.search((page.text or "")[:2000]))
                except httpx.HTTPError:
                    pass
        return at_mfa

    async def _mfa_probe(self, run: "_MfaRun", client, path: str) -> ValidationResult | None:
        """One protected page read with the step-1-only session: confirmed when it
        shows the account and the anonymous control is denied; else None (a reached
        page whose control did not deny is kept on run.unproven)."""
        from harness.missing_auth_probe import _substantive
        exchange, username = run.exchange, run.username
        url = run.origin + path
        try:
            got = await self._send(client, "GET", url, self._headers(exchange), None)
        except httpx.HTTPError:
            return None
        body = got.text or ""
        low = body.lower()
        # Require a POSITIVE authenticated-session signal (a logout control or
        # the account's own username). This distinguishes the real account page
        # from a served 2FA-prompt page, without keying on page chrome (the lab
        # title/nav can mention "2fa") -- an enforcing app shows a code prompt
        # here, not the logged-in account, so it lacks this signal.
        authed = ("log out" in low or "logout" in low
                  or (username and username.lower() in low))
        if not (_substantive(got.status_code, body) and authed):
            return None
        public, anon_got, anon_answer, denial = await self._mfa_anon_control(run, url)
        if public:
            return None
        if not denial:
            run.unproven = run.unproven or (
                f"GET {url} returned authenticated content (HTTP {got.status_code}) to the "
                f"step-1-only session, but the same path with no session answered "
                f"{anon_answer}, which is not an authorization denial (only 401/403, a redirect "
                f"to a login page or a login page is), so the page may be public or broken "
                f"rather than protected.")
            return None
        return ValidationResult(
            self.name, "confirmed", run.fc, confidence=0.9,
            summary=f"Two-factor authentication bypass confirmed: {path} is reachable with a session "
                    f"that only completed step 1 (username+password), before the second factor.",
            evidence=f"Login required a second factor (marker in the login response/redirect), yet "
                     f"GET {url} returned authenticated content (HTTP {got.status_code}) while the same "
                     f"path with no session was denied ({denial}). The protected page is reachable "
                     f"without the 2FA code -- the second factor is not enforced on the session."
            # Ticket 6: the step-1 login that stopped at the second factor
            # (baseline), the partial session reaching the page (attack), and the
            # same page denied with no session (control).
        ).with_artifacts(baseline=run.resp, attack=got, controls=[anon_got])

    async def _mfa_anon_control(self, run: "_MfaRun", url: str):
        """Control: the same resource with NO session must be denied, else it is
        simply public (not a bypass). Returns (public, anonymous answer, how it
        answered when not a denial, the denial)."""
        from harness.missing_auth_probe import _substantive
        anon_answer, denial = "", ""
        async with GatedAsyncClient(self.run_context.gate, self.name, run_context=self.run_context,
                                    timeout=self.timeout,
                                    follow_redirects=False, verify=False) as anon:
            try:
                anon_got = await self._send(anon, "GET", url, self._headers(run.exchange), None)
            except httpx.HTTPError as e:
                anon_got, anon_answer = None, f"a transport error ({type(e).__name__})"
        if anon_got is not None:
            if _substantive(anon_got.status_code, anon_got.text or ""):
                return True, anon_got, anon_answer, denial
            # Only a healthy denial
            # counts, the rule session fixation uses (E3). A redirect to the
            # second-factor step is not "log in first", even under a
            # login-looking path, and any other answer (a 5xx, a 404, a 429,
            # another redirect) says nothing about whether the page is
            # protected.
            status = anon_got.status_code
            location = anon_got.headers.get("location") or ""
            blocker = intermediary_block(anon_got.text or "")
            if 300 <= status < 400 and _MFA_MARKERS.search(location):
                anon_answer = f"HTTP {status}, a redirect to the second-factor step {location}"
            else:
                denial = _anonymous_denial(status, anon_got.text or "", location)
                if not denial:
                    anon_answer = f"HTTP {status}" + (
                        f" (redirect to {location})" if 300 <= status < 400 and location else "") + (
                        f" with an intermediary's block page ({blocker}), not the application's"
                        if blocker else "")
        return False, anon_got, anon_answer, denial

    async def _refresh_login_body(self, client, exchange) -> str:
        """Return the login body with any CSRF field replaced by a token freshly
        minted in THIS client's session (GET the login page). No csrf field, or the
        page cannot be read, -> the captured body unchanged."""
        fields, kind = _parse_body(exchange)
        csrf_key = next((k for k in fields if re.search(r"csrf|xsrf|authenticity|_token|nonce", k, re.I)), None)
        if csrf_key is None:
            return exchange.request_body

        from harness.validators.source_form import fetch_source_form, CSRF_FIELD_RE

        def select(forms):
            # First form carrying a (non-empty) matching field -- same rule as
            # the original inline loop: the FIRST name-matching field in a form
            # is taken, so a form whose only matching field is empty is skipped
            # entirely (not its other fields).
            for f in forms:
                tok = next((fld.value for fld in f.fields
                            if fld.name == csrf_key or CSRF_FIELD_RE.search(fld.name or "")), None)
                if tok:
                    return f
            return None

        try:
            found = await fetch_source_form(client, [exchange.url], self._headers(exchange), select,
                                            run=self.run_context)
        except Exception:  # boundary: falls back to the captured body
            return exchange.request_body
        if found is None:
            return exchange.request_body
        tok = next((fld.value for fld in found.form.fields
                    if fld.name == csrf_key or CSRF_FIELD_RE.search(fld.name or "")), None)
        if not tok:
            return exchange.request_body
        updated = dict(fields); updated[csrf_key] = tok
        return _encode(updated, kind)

    # --- weak password policy -------------------------------------------------
    async def _check_weak_password(self, exchange) -> ValidationResult:
        fc = "weak_password"
        fields, kind = _parse_body(exchange)
        pkey = _find_key(fields, _PASS_KEYS)
        if not pkey:
            return self._skip("no password field to test a strength policy", fc)
        ukey = _find_key(fields, _USER_KEYS)
        probe = dict(fields)
        probe[pkey] = _WEAK_PASSWORD
        # unique throwaway identity so we don't collide with an existing account.
        # Neutral throwaway identity -- must NOT contain words the rejection regex
        # looks for (e.g. "policy"), or the reflected username would self-trip it.
        nonce = secrets.token_hex(4)
        if ukey:
            base = str(fields.get(ukey) or "probe")
            probe[ukey] = f"qaprobe{nonce}@example.com" if "@" in base else f"qaprobe{nonce}"
        for extra_email in ("email",):
            ek = _find_key(fields, (extra_email,))
            if ek and ek != ukey:
                probe[ek] = f"qaprobe{nonce}@example.com"
        method = (exchange.method or "POST").upper()
        async with GatedAsyncClient(self.run_context.gate, self.name, run_context=self.run_context,
                                    timeout=self.timeout,
                                    follow_redirects=False, verify=False) as client:
            resp = await self._send(client, method, exchange.url,
                                    self._headers(exchange), _encode(probe, kind))
            body = (resp.text or "")[:400]
        # Accepted weak password: 2xx and the response doesn't signal a policy rejection.
        rejected = re.search(r"weak|too short|at least \d+|minimum|complexity|policy|strength|invalid password",
                             body, re.I)
        if throttled(resp.status_code):
            return ValidationResult(self.name, "inconclusive", fc, confidence=0.0,
                                    summary=f"Weak password policy not tested: {throttled(resp.status_code)}.")
        if 200 <= resp.status_code < 300 and not rejected:
            return ValidationResult(
                self.name, "confirmed", fc, confidence=0.8,
                summary=f"Weak password policy confirmed: '{_WEAK_PASSWORD}' accepted at {urlsplit(exchange.url).path}.",
                evidence=f"Registering with password '{_WEAK_PASSWORD}' returned HTTP {resp.status_code} with no "
                         f"strength/complexity rejection -- the endpoint enforces no meaningful password policy.")
        # Held only when the policy rejection itself was observed; a bare
        # non-2xx without a policy message may be a broken request.
        return self._not(f"weak password rejected or not accepted (HTTP {resp.status_code})", fc,
                         CONTROL_HELD if rejected else "")

    # --- username enumeration -------------------------------------------------
    async def _check_username_enum(self, exchange, new_lookup_leg: bool = False
                                   ) -> ValidationResult:
        """The same request with an existing account's identifier and a nonexistent
        one, after masking the echoed identifier and per-request tokens. The
        identifier is the captured login/reset body's username field, or -- for a
        lookup that takes it in the query (GET ...?email=) -- that parameter, set
        to a run identity's own identifier (an account known to exist). A driver
        over _enum_case, _enum_probe and _enum_verdict."""
        case = self._enum_case(exchange)
        if isinstance(case, ValidationResult):
            return case
        async with GatedAsyncClient(self.run_context.gate, self.name, run_context=self.run_context,
                                    timeout=self.timeout,
                                    follow_redirects=False, verify=False) as client:
            case.r_valid = await self._enum_probe(case, client, case.valid_user)
            case.r_invalid = await self._enum_probe(case, client, case.invalid_user)
        case.vstatus, case.istatus = case.r_valid.status_code, case.r_invalid.status_code
        case.vmask = _mask_echo(case.r_valid.text or "", case.valid_user)
        case.imask = _mask_echo(case.r_invalid.text or "", case.invalid_user)
        return await self._enum_verdict(case, new_lookup_leg)

    def _enum_case(self, exchange) -> "ValidationResult | _EnumCase":
        """The identifier to test, a non-existent one and the request to send them
        in; a skip when the capture carries no identifier."""
        fc = "username_enumeration"
        fields, kind = _parse_body(exchange)
        ukey = _find_key(fields, _USER_KEYS)
        query = None if ukey else _query_identifier(exchange)
        if not ukey and query is None:
            return self._skip("no username/email field to test enumeration", fc)
        pkey = _find_key(fields, _PASS_KEYS) if ukey else None
        known_as, qname = "", ""
        if query is not None:
            qname, valid_user = query[0], str(query[1] or "")
            known = _identity_identifiers(self.run_context)
            if valid_user.strip().lower() in known:
                known_as = "a run identity's own identifier"
            else:
                wants_email = "@" in valid_user or not valid_user
                shaped = sorted(i for i in known if ("@" in i) == wants_email)
                if shaped:
                    valid_user, known_as = shaped[0], (
                        "a run identity's own identifier, in place of the captured value")
        else:
            valid_user = str(fields.get(ukey) or "")
        if not valid_user:
            return self._skip("captured username is empty", fc)
        invalid_user = (f"nouser_{secrets.token_hex(4)}@example.com" if "@" in valid_user
                        else f"nouser_{secrets.token_hex(4)}")
        wrong_pw = "wrongpw_" + secrets.token_hex(4)
        method = (exchange.method or "POST").upper()
        headers = self._headers(exchange)
        if query is not None and not exchange.request_body:
            headers = {k: v for k, v in headers.items() if k.lower() != "content-type"}
        return _EnumCase(fc, exchange, fields, kind, ukey, pkey, query, qname, valid_user, known_as,
                         invalid_user, wrong_pw, method, headers)

    async def _enum_probe(self, case: "_EnumCase", client, u):
        """Send the probe for identifier `u`."""
        exchange = case.exchange
        if case.query is not None:
            return await self._send(client, case.method, _with_query_value(exchange.url, case.qname, u),
                                    case.headers, exchange.request_body or None)
        f = dict(case.fields); f[case.ukey] = u
        if case.pkey:
            f[case.pkey] = case.wrong_pw
        return await self._send(client, case.method, exchange.url, case.headers, _encode(f, case.kind))

    async def _enum_proof(self, case: "_EnumCase") -> dict:
        """Ticket 6 proof exchanges, never verdict inputs: the non-existent
        account's answer (baseline), the existing account's (attack), and a
        second non-existent account (control), named only when it answers
        exactly like the first, so the difference is not per-request noise.
        Outside a run the control is not sent: it would name nothing."""
        r_invalid, r_valid = case.r_invalid, case.r_valid
        if self.run_context is None:
            return {"baseline": r_invalid, "attack": r_valid}
        other_user = (f"nouser_{secrets.token_hex(4)}@example.com" if "@" in case.valid_user
                      else f"nouser_{secrets.token_hex(4)}")
        control = None
        try:
            async with GatedAsyncClient(self.run_context.gate, self.name, run_context=self.run_context,
                                        timeout=self.timeout,
                                        follow_redirects=False, verify=False) as client:
                control = await self._enum_probe(case, client, other_user)
        except (SafetyGateBlocked, httpx.HTTPError):
            control = None
        if control is not None and (
                control.status_code != case.istatus
                or _mask_echo(control.text or "", other_user).strip() != case.imask.strip()):
            control = None
        return {"baseline": r_invalid, "attack": r_valid, "controls": [control]}

    async def _enum_verdict(self, case: "_EnumCase", new_lookup_leg: bool) -> ValidationResult:
        """Whether the two answers discriminate account existence."""
        fc, query, known_as, exchange = case.fc, case.query, case.known_as, case.exchange
        vstatus, istatus, vmask, imask = case.vstatus, case.istatus, case.vmask, case.imask
        if limited := throttled(vstatus) or throttled(istatus):
            # A rate limiter answering one probe makes the two differ, or both alike.
            return ValidationResult(self.name, "inconclusive", fc, confidence=0.0,
                                    summary=f"Username enumeration not tested: {limited}.",
                                    evidence=f"Existing account -> HTTP {vstatus}, non-existent -> "
                                             f"HTTP {istatus}; identifiers redacted.")
        where = f"{case.method} {urlsplit(exchange.url).path}?{case.qname}=" if query is not None else ""
        if query is not None:
            how = (f"Same {where} lookup: an existing account ({known_as})" if known_as
                   else f"Same {where} lookup: the captured identifier")
        else:
            how = "Same wrong password: existing user"
        if query is not None and new_lookup_leg and not self.confirm_lookup and (
                vstatus != istatus or vmask.strip() != imask.strip()):
            differ = (f"HTTP {vstatus} vs HTTP {istatus}" if vstatus != istatus
                      else f"identical status ({vstatus}), different bodies after masking")
            return ValidationResult(
                self.name, "not_confirmed", fc, confidence=0.5,
                summary=(f"Lead, not confirmed (validators.auth_sequence.confirm_lookup is off, "
                         f"set false in config): account enumeration through the lookup "
                         f"{where}: an existing account and a non-existent one answer "
                         f"differently ({differ})."),
                evidence=(f"{how} and a random non-existent one: {differ}. The identifiers "
                          f"are redacted here."),
                limitation="a lookup discrimination confirms only with "
                           "validators.auth_sequence.confirm_lookup: true",
                manual_verification=("Look up a known account and an unknown one at the "
                                     "same route; compare the answers."),
            ).with_artifacts(**await self._enum_proof(case))
        if vstatus != istatus:
            return ValidationResult(
                self.name, "confirmed", fc, confidence=0.8,
                summary="Username enumeration confirmed: valid vs invalid account give different HTTP status"
                        + (f" at {where}" if where else "") + ".",
                evidence=f"{how} -> HTTP {vstatus}, non-existent user -> HTTP "
                         f"{istatus}. The status discriminates account existence."
            ).with_artifacts(**await self._enum_proof(case))
        if vmask.strip() != imask.strip():
            return ValidationResult(
                self.name, "confirmed", fc, confidence=0.75,
                summary="Username enumeration confirmed: valid vs invalid account give different responses"
                        + (f" at {where}" if where else "") + ".",
                evidence=f"{how} and a non-existent one, identical status ({vstatus}); after masking the "
                         f"echoed username and stripping dynamic tokens, the bodies still differ, leaking "
                         f"which usernames exist."
            ).with_artifacts(**await self._enum_proof(case))
        if query is not None and not known_as:
            return ValidationResult(
                self.name, "inconclusive", fc, confidence=0.0,
                summary=f"Username enumeration not tested at {where}: the captured identifier is not "
                        f"known to exist (no run identity carries it), so its answer matching a "
                        f"non-existent one's proves nothing.",
                evidence="Register an identity whose token names its account and re-run.")
        if query is not None:
            # Held when the account known to exist got a successful answer
            # that matched a non-existent one's (a uniform response observed).
            return self._not(
                f"an existing account ({known_as}) and a non-existent one produced indistinguishable "
                f"responses at {where} (no enumeration for that account; an account lacking the "
                f"looked-up data answers like a missing one)", fc,
                CONTROL_HELD if 200 <= vstatus < 300 else "")
        return self._not("valid and invalid usernames produced indistinguishable responses (no enumeration)", fc)
