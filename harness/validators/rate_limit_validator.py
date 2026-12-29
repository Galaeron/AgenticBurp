"""
Rate-limit / lockout absence confirmation leg (V4, WSTG-ATHN-03 / WSTG-BUSL-07).

Oracle (LEG_DECISIONS.md #4): N rapid attempts against an authentication (or
other should-be-limited) endpoint all reach the server with no 429 / lockout /
Retry-After after a threshold -> the endpoint enforces no rate limit.

The decision this leg encodes: "how many attempts = no rate limit, reconciled
with the mutating-burst ceiling." It requests a burst of `min_attempts` via the
safety gate's authorize_burst (so the operator's max_burst_size + the hard
ceiling still cap it). When the gate allows fewer than min_attempts but still
>= 2, the leg fires the reduced burst at lower confidence rather than skipping
entirely. min_attempts defaults to 5 (> typical lockout thresholds of 3,
reasonable with default burst ceilings).

SAFE subset: it REPLAYS THE CAPTURED REQUEST UNCHANGED, N times. A captured login
carries valid credentials, so N successful logins with no throttle is the finding
-- and valid logins don't lock the real account. It deliberately does NOT hammer
wrong credentials (that would risk locking a legitimate account -- the destructive
lockout-trigger variant needs explicit authorization). Mutating; the burst is
authorised once through the gate (needs allow_mutating_replay) then fired via a
plain client, exactly like the race-condition leg.

Reset-answer mode. A reset or recovery-answer write (an account
identifier plus an answer field) is NOT replayed unchanged: replaying a
successful reset resets again. Instead the burst sends WRONG answers, each one
different, and every other field exactly as captured. It sends only when:
  - the identifier is a run-owned identity's own account (never a real user's);
  - the captured reset was accepted, so the new-password fields it carries are
    already the account's password: even an answer the server wrongly accepts
    changes nothing;
  - each wrong answer is rejected. An accepted one stops the burst at once.
All wrong answers rejected, every attempt answered, none throttled: a
confirmation (validators.rate_limit.confirm_reset_answer, on by default since the
owner decision of 2026-11-19); with the key set false, a LEAD.

Failed-login mode. When the captured
exchange is the declared login of a run-owned identity (validators/owned_login),
the leg sends `min_attempts` WRONG-password logins for that identity (through
authorize_burst, so validators.max_burst_size caps it), then one login with its
real declared password. The real login must still succeed with no throttle
signal (429/503, Retry-After, lockout or captcha wording): that confirms "no
lockout or rate limit on failed logins". The account it acts on is always the
run's own; its credentials come from the identity configuration and are never
printed. If the real login fails afterwards, the verdict is not-vulnerable and
names the account as left locked.
"""
from __future__ import annotations
from harness import guardrails, scope_lock

import json
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import httpx

from harness import global_throttle
from harness.models import Finding, HttpExchange
from harness.safety_gate import HARD_MAX_MUTATING_REQUESTS_PER_FINDING
from .routing import LabelRule
from .base import Validator, ValidationResult
from . import effects as fx
from .send_failures import burst_guardrail, case_of, write_shortfall

# Language / signals that a rate limit or lockout DID engage -- any of these on
# any attempt refutes "no rate limiting".
_THROTTLE_MARKERS = re.compile(
    r"rate ?limit|too many (requests|attempts)|slow down|try again later|"
    r"temporarily (locked|blocked)|account (locked|is locked)|lockout|"
    # The number alone may be part of a token or an id: it counts as a named status only.
    r"throttl|(?:http(?:/[\d.]+)?|status(?:code)?|code|error)[^\w]{0,6}429(?!\w)|>\s*429(?!\w)|retry.?after",
    re.IGNORECASE,
)


def is_throttle_signal(status_code: int | None, retry_after_present: bool, body: str) -> bool:
    """Whether one answered attempt shows a rate limit or lockout engaging:
    429/503, a Retry-After header, or throttle/lockout wording in the body.
    Pure; the local burst and the Burp plane's posted burst
    (plane_observations) are judged by it."""
    if status_code in (429, 503) or retry_after_present:
        return True
    return bool(_THROTTLE_MARKERS.search(body or ""))


_ANSWER_KEY = re.compile(r"answer", re.I)
_RESET_PATH = re.compile(r"reset|recover|forgot", re.I)
_NEW_SECRET_KEY = re.compile(r"pass|new|repeat|confirm", re.I)
_REJECTED = re.compile(r"\b(wrong|invalid|incorrect|failed|denied|mismatch|not match)", re.I)


def reset_answer_shape(exchange: HttpExchange) -> tuple[str, str] | None:
    """(identifier field, answer field) of a reset / recovery-answer write, else
    None. Needs both fields, plus a new-secret field or a reset-like path."""
    from .auth_sequence_validator import _parse_body, _find_key, _PASS_KEYS, _USER_KEYS
    if (exchange.method or "GET").upper() not in ("POST", "PUT", "PATCH"):
        return None
    fields, _kind = _parse_body(exchange)
    ukey = _find_key(fields, _USER_KEYS)
    akey = next((k for k in fields if _ANSWER_KEY.search(k) and k.lower() not in _PASS_KEYS
                 and isinstance(fields[k], (str, int)) and not isinstance(fields[k], bool)),
                None)
    if not ukey or not akey:
        return None
    others = [k for k in fields if k not in (ukey, akey)]
    if not (_RESET_PATH.search(urlsplit(exchange.url).path)
            or any(_NEW_SECRET_KEY.search(k) for k in others)):
        return None
    return ukey, akey


# Wording that a login is locked out or challenged (beyond _THROTTLE_MARKERS).
_LOCKED = re.compile(r"locked|lockout|suspended|captcha|verify you are (a )?human|"
                     r"too many", re.I)


def _rejected(resp) -> bool:
    status = resp.status_code or 0
    return not 200 <= status < 300 or bool(_REJECTED.search(resp.text or ""))


@dataclass
class _ReplayBurst:
    """One replay burst of the captured request: what it sends and what came back.
    An attempt that got no response is never counted as "not limited": a dropped or
    refused attempt may itself be the throttle."""
    method: str
    url: str
    headers: dict
    content: str | None
    allowed: int                                         # the burst size the gate authorized
    case_ref: str = ""                                   # the finding its writes count against
    completed: int = 0
    statuses: dict = field(default_factory=dict)         # status -> answered attempts
    refused: str = ""                                    # the run's refusal, once it refused
    errors: list = field(default_factory=list)           # attempts that got no response


def _sendable_headers(exchange: HttpExchange) -> dict:
    """The captured request's headers without the two the transport writes itself."""
    return {k: v for k, v in (exchange.request_headers or {}).items() if k.lower() not in ("content-length", "host")}


class RateLimitValidator(Validator):
    name = "rate_limit"
    # Engagement-path labels this leg confirms (validators/routing.py).
    engagement_labels = LabelRule(phrases=("rate limit", "rate_limit", "lockout", "brute"))
    finding_classes = {"rate_limit", "rate limit", "no rate limiting", "missing rate limit",
                       "missing rate limiting", "brute force", "brute_force", "brute-force",
                       "account lockout", "weak lockout", "lockout", "no lockout"}
    active = True
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS, fx.BURST})

    def __init__(self, *, allowed_hosts: list[str] | None = None, timeout: float = 10.0,
                 min_attempts: int = 5, run_context=None, confirm_reset_answer: bool = True):
        self.allowed_hosts = allowed_hosts or []
        self.timeout = timeout
        self.min_attempts = max(2, int(min_attempts))
        self.run_context = run_context
        self.confirm_reset_answer = bool(confirm_reset_answer)

    def applies(self, finding: Finding, exchange: HttpExchange) -> bool:
        if not super().applies(finding, exchange):
            return False
        return (exchange.method or "GET").upper() not in ("GET", "HEAD", "OPTIONS")

    def _skip(self, why: str, guardrail=None) -> ValidationResult:
        return ValidationResult(self.name, "skipped", "rate_limit", summary=why, guardrail=guardrail)

    def _clamped(self, allowed: int) -> dict | None:
        """G2a: the burst guardrail when the gate allowed fewer than min_attempts."""
        if allowed >= self.min_attempts:
            return None
        return guardrails.make("burst_limit", required=self.min_attempts,
                               reason=f"the gate allowed {allowed} of {self.min_attempts} attempts").to_dict()

    def _throttled(self, resp) -> bool:
        if resp is None:
            return False
        headers = getattr(resp, "headers", {}) or {}
        return is_throttle_signal(resp.status_code, any(k.lower() == "retry-after" for k in headers),
                                  resp.text or "")

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        host = urlsplit(exchange.url).hostname or ""
        if self.allowed_hosts and not scope_lock.host_in_scope(exchange.url, self.allowed_hosts):
            return self._skip(f"host {host!r} out of scope")
        method = (exchange.method or "POST").upper()
        from .owned_login import owned_login_for
        login = owned_login_for(self.run_context, exchange)
        if login is not None:
            return await self._failed_login_burst(login, case_of(finding))
        shape = reset_answer_shape(exchange)
        if shape is not None:
            return await self._reset_answer_burst(exchange, method, *shape, case_ref=case_of(finding))
        burst = self._replay_plan(exchange, method, case_of(finding))
        if isinstance(burst, ValidationResult):
            return burst
        try:
            throttled = await self._replay_burst(burst)
        except Exception as e:  # boundary: reported as skipped with the error type, not a negative
            return self._skip(f"burst failed: {e.__class__.__name__}")
        if throttled is not None:
            return throttled
        return self._replay_verdict(burst)

    def _unpaid(self, case_ref: str, method: str, attempts: int, more: int = 0) -> ValidationResult | None:
        """The skip when the finding's write ceiling does not pay for every attempt (and `more`)."""
        short = write_shortfall(self.run_context, self.name, case_ref, method, attempts + more,
                                f"{attempts} attempts" + (" and the real login" if more else ""))
        return None if short is None else self._skip(short[0], short[1].to_dict())

    def _replay_plan(self, exchange: HttpExchange, method: str,
                     case_ref: str = "") -> "_ReplayBurst | ValidationResult":
        """The captured request's replay burst, sized by the safety gate, or why it is skipped."""
        gate = self.run_context.gate
        decision = gate.authorize_burst(
            validator_name=self.name, method=method, url=exchange.url,
            requested_burst_size=self.min_attempts, body=exchange.request_body)
        if not decision.allowed:
            return self._skip(f"burst not authorized by safety gate: {decision.reason}",
                              burst_guardrail(decision, self.min_attempts))
        allowed = decision.allowed_burst_size
        if allowed < 2:
            return self._skip(
                f"burst ceiling {allowed} is below 2 -- need at least 2 attempts to "
                f"test rate limiting (raise validators.max_burst_size)",
                burst_guardrail(decision, self.min_attempts))
        if (unpaid := self._unpaid(case_ref, method, allowed)) is not None:
            return unpaid
        headers = _sendable_headers(exchange)
        return _ReplayBurst(method, exchange.url, headers, exchange.request_body or None, allowed, case_ref)

    async def _replay_burst(self, burst: "_ReplayBurst") -> ValidationResult | None:
        """Up to `allowed` replays; the first throttle signal ends it (the endpoint IS limited)."""
        for attempt in range(1, burst.allowed + 1):
            stop, resp = await self._replay_attempt(burst, attempt)
            if stop:
                break
            if resp is None:
                continue
            burst.completed += 1
            burst.statuses[resp.status_code] = burst.statuses.get(resp.status_code, 0) + 1
            if self._throttled(resp):
                return ValidationResult(
                    self.name, "not_confirmed", "rate_limit", confidence=0.2,
                    summary=f"Rate limiting / lockout engaged after {burst.completed} attempt(s) -- "
                            f"the endpoint IS limited.",
                    evidence=f"Attempt {burst.completed} returned a throttle signal "
                             f"(status/Retry-After/marker). Status distribution: {burst.statuses}.")
        return None

    async def _replay_attempt(self, burst: "_ReplayBurst", attempt: int):
        """One replay through the run: (stop, response). The response is None when the
        attempt got none (noted in `errors`); stop is set once the run refuses (budget,
        scope), after which nothing more can send."""
        try:
            # Only through the run (Validator's no-run guard).
            from types import SimpleNamespace
            from harness.run_context import TypedRequest
            from .transport import bind_session
            session_ref, request_headers = bind_session(self.run_context, burst.headers)
            result = await self.run_context.executor().execute(
                TypedRequest(burst.method, burst.url, headers=request_headers,
                             body=burst.content),
                capability=self.name, session_ref=session_ref, case_ref=burst.case_ref)
            if not result.executed:
                burst.refused = result.outcome
                return True, None
            if not result.ok:
                burst.errors.append(f"attempt {attempt}: "
                                    f"{getattr(result.artifact, 'transport_outcome', '') or result.error}")
                return False, None
            return False, SimpleNamespace(status_code=result.status, text=result.body, headers=result.headers)
        except httpx.HTTPError as e:
            burst.errors.append(f"attempt {attempt}: {e.__class__.__name__}")
            return False, None

    def _replay_verdict(self, burst: "_ReplayBurst") -> ValidationResult:
        """Too few answers is a skip and an unanswered attempt an incomplete check; otherwise
        an observation, never a confirmation (see below)."""
        completed, statuses, allowed = burst.completed, burst.statuses, burst.allowed
        if completed < 2:
            return self._skip(f"only {completed} attempt(s) completed -- too few for any claim")
        if burst.refused or burst.errors:
            refused, errors = burst.refused, burst.errors
            failed = len(errors) + (allowed - completed - len(errors) if refused else 0)
            why = "; ".join(([f"refused by the run ({refused})"] if refused else []) + errors[:3])
            return ValidationResult(
                self.name, "inconclusive", "rate_limit", confidence=0.0,
                summary=f"Rate-limit check incomplete: {failed} of {allowed} attempt(s) got no "
                        f"response ({why}); not a negative result",
                evidence=f"{completed} answered attempt(s) carried no 429/Retry-After/lockout "
                         f"signal (status distribution: {statuses}), but an attempt that got no "
                         f"response may itself have been throttled or dropped.")

        # RETIRED (review 2026-09-09): replaying a VALID captured request N times
        # without a 429 does NOT confirm a rate-limit / lockout bypass. A failed-
        # login lockout triggers on INVALID credentials, so a valid-request burst
        # cannot establish it; this leg also counted any non-throttle response
        # (incl. 5xx) as a clean attempt, and had as little as 2 attempts confirm.
        # It now emits an OBSERVATION ("no throttle in N attempts"), never a
        # confirmation. Re-qualify: authorized test account, an invalid-credential
        # burst, an explicit lockout policy/window, and a cooldown/reset control --
        # only then may this emit confirmed=True again (and re-add to the gate's
        # LIVE set if promoted).
        return ValidationResult(
            self.name, "not_confirmed", "rate_limit",
            confidence=0.3 if completed >= self.min_attempts else 0.15,
            summary=f"OBSERVATION (not confirmed): {completed} rapid {burst.method} attempts to "
                    f"{burst.url} reached the server with no 429/Retry-After/lockout signal. "
                    f"This is NOT a confirmed rate-limit bypass -- replaying a VALID request "
                    f"cannot establish failed-login lockout, and non-throttle responses count as "
                    f"attempts. Needs an invalid-credential control + explicit policy window.",
            evidence=f"Replayed the captured request {completed} times (min_attempts "
                     f"{self.min_attempts}). Status distribution: {statuses}.")

    async def _failed_login_burst(self, login, case_ref: str = "") -> ValidationResult:
        """Wrong-password burst, then the real login, for a run-owned identity
        (module doc). Never prints the identity's user or password."""
        import secrets
        fc = "rate_limit"
        run = self.run_context
        where = f"{login.method} {urlsplit(login.url).path}"
        account = login.label
        decision = run.gate.authorize_burst(
            validator_name=self.name, method=login.method, url=login.url,
            # The real login after them is a write too: together at most what one finding may send.
            requested_burst_size=min(self.min_attempts, HARD_MAX_MUTATING_REQUESTS_PER_FINDING - 1), body=None)
        if not decision.allowed:
            return self._skip(f"burst not authorized by safety gate: {decision.reason}",
                              burst_guardrail(decision, self.min_attempts))
        allowed = decision.allowed_burst_size
        if allowed < 2:
            return self._skip(f"burst ceiling {allowed} is below 2 (raise validators.max_burst_size); "
                              f"no wrong-password login was sent", burst_guardrail(decision, self.min_attempts))
        if (unpaid := self._unpaid(case_ref, login.method, allowed, 1)) is not None:
            return unpaid
        statuses: dict[int, int] = {}
        completed, refused, errors, throttled_at = 0, "", [], 0
        for attempt in range(1, allowed + 1):
            resp, why = await self._send_login(login, "wrong-" + secrets.token_hex(6), case_ref)
            if resp is None:
                if why.startswith("refused"):
                    refused = why
                    break
                errors.append(f"attempt {attempt}: {why}")
                continue
            completed += 1
            statuses[resp.status_code] = statuses.get(resp.status_code, 0) + 1
            if self._throttled(resp) or _LOCKED.search(resp.text or ""):
                throttled_at = completed
                break
            if not _rejected(resp):
                return ValidationResult(
                    self.name, "inconclusive", fc, confidence=0.0,
                    summary=f"Failed-login check stopped at {where}: wrong password {completed} for "
                            f"run identity {account!r} was not rejected (HTTP {resp.status_code}).",
                    evidence=f"Status distribution: {statuses}. Credentials redacted.",
                    manual_verification="Check by hand whether this login verifies the password.")
        if refused or errors or (completed < 2 and not throttled_at):
            why = "; ".join(([refused] if refused else []) + errors[:3])
            return ValidationResult(
                self.name, "inconclusive", fc, confidence=0.0,
                summary=f"Failed-login check incomplete at {where}: {completed} of {allowed} "
                        f"wrong-password login(s) answered" + (f" ({why})" if why else ""),
                evidence=f"Status distribution: {statuses}.")
        resp, why = await self._send_login(login, None, case_ref)
        real_ok = (resp is not None and 200 <= (resp.status_code or 0) < 300
                   and not _rejected(resp) and not self._throttled(resp)
                   and not _LOCKED.search(resp.text or "")
                   and login.credential_headers(resp.status_code, resp.text, resp.headers) is not None)
        evidence = (f"{completed} wrong-password login(s) for run identity {account!r} "
                    f"(status distribution: {statuses}, burst ceiling {allowed}), then one login "
                    f"with its declared password: "
                    + (f"HTTP {resp.status_code}" if resp is not None else why)
                    + ". Credentials redacted.")
        raw = json.dumps({"check": "failed_login_burst", "identity": account,
                          "wrong_attempts": completed, "statuses": statuses,
                          "throttled_at": throttled_at, "real_login_ok": real_ok})
        if not real_ok:
            return ValidationResult(
                self.name, "not_confirmed", fc, confidence=0.0,
                summary=f"Failed logins are limited at {where}: after {completed} wrong password(s) "
                        f"the real login for run identity {account!r} did not succeed. The account "
                        f"{account!r} is left locked (or throttled) by this check.",
                evidence=evidence, raw_output=raw,
                limitation=f"run identity {account!r} is left locked; later legs that use it may "
                           f"fail until the lockout expires or it is unlocked")
        if throttled_at:
            return ValidationResult(
                self.name, "not_confirmed", fc, confidence=0.1,
                summary=f"Failed logins are limited at {where}: a throttle or lockout signal after "
                        f"{throttled_at} wrong password(s); the real login still works.",
                evidence=evidence, raw_output=raw)
        if completed >= self.min_attempts:
            return ValidationResult(
                self.name, "confirmed", fc, confidence=0.8,
                summary=f"No lockout or rate limit on failed logins at {where}: {completed} wrong "
                        f"passwords in a row for run identity {account!r} were each rejected with "
                        f"no throttle, and the real login still succeeded.",
                evidence=evidence, raw_output=raw,
                impact_hits=completed, impact_trials=allowed,
                impact_unit="wrong-password logins answered with no throttle or lockout")
        why = f"only {completed} of min_attempts {self.min_attempts} attempts were allowed"
        return ValidationResult(
            self.name, "not_confirmed", fc, confidence=0.4,
            summary=f"Lead, not confirmed ({why}): {completed} wrong passwords at {where} drew no "
                    f"throttle and the real login still succeeded.",
            evidence=evidence, raw_output=raw, limitation=why, guardrail=self._clamped(allowed),
            manual_verification="Raise validators.max_burst_size to min_attempts to confirm.")

    async def _send_login(self, login, password, case_ref: str = ""):
        """One anonymous login for `login` (password None = its declared one) via
        the run's executor. (response, "") or (None, why)."""
        from types import SimpleNamespace
        from harness.run_context import TypedRequest
        from .transport import bind_session
        run = self.run_context
        request = login.request(password)
        session_ref, bound = bind_session(run, dict(request.headers or {}))
        result = await run.executor().execute(
            TypedRequest(request.method, request.url, headers=bound, body=request.body),
            capability=self.name, session_ref=session_ref, case_ref=case_ref)
        if not result.executed:
            return None, f"refused by the run ({result.outcome})"
        if not result.ok:
            return None, str(getattr(result.artifact, "transport_outcome", "") or result.error)
        return SimpleNamespace(status_code=result.status, text=result.body or "",
                               headers=result.headers or {}), ""

    async def _reset_answer_burst(self, exchange, method, ukey, akey, case_ref: str = "") -> ValidationResult:
        """Wrong-answer burst against a run-owned account's reset (module doc)."""
        import secrets
        from types import SimpleNamespace
        from harness.run_context import TypedRequest
        from .auth_sequence_validator import _encode, _identity_identifiers, _parse_body
        from .transport import bind_session
        fc = "rate_limit"
        run = self.run_context
        if run is None:
            return self._skip("reset-answer guessing needs a run context (run-owned identities)")
        fields, kind = _parse_body(exchange)
        account = str(fields.get(ukey) or "").strip().lower()
        if not account or account not in _identity_identifiers(run):
            return self._skip("reset-answer guessing is sent only for a run-owned identity's own "
                              "account; this reset names another account (redacted)")
        captured_status = exchange.response_status or 0
        if not 200 <= captured_status < 300 or _REJECTED.search(exchange.response_body or ""):
            return self._skip("the captured reset was not accepted, so its new-password fields may "
                              "not be the account's current password: a wrongly accepted answer "
                              "could change it, so nothing is sent")
        decision = run.gate.authorize_burst(
            validator_name=self.name, method=method, url=exchange.url,
            requested_burst_size=self.min_attempts, body=exchange.request_body)
        if not decision.allowed:
            return self._skip(f"burst not authorized by safety gate: {decision.reason}",
                              burst_guardrail(decision, self.min_attempts))
        allowed = decision.allowed_burst_size
        if allowed < 2:
            return self._skip(f"burst ceiling {allowed} is below 2 (raise validators.max_burst_size)",
                              burst_guardrail(decision, self.min_attempts))
        if (unpaid := self._unpaid(case_ref, method, allowed)) is not None:
            return unpaid
        headers = _sendable_headers(exchange)
        where = f"{method} {urlsplit(exchange.url).path}"
        statuses: dict[int, int] = {}
        completed, refused, errors = 0, "", []
        for attempt in range(1, allowed + 1):
            attempt_fields = dict(fields)
            attempt_fields[akey] = "wrong-" + secrets.token_hex(4)
            session_ref, bound = bind_session(run, headers)
            result = await run.executor().execute(
                TypedRequest(method, exchange.url, headers=bound,
                             body=_encode(attempt_fields, kind)),
                capability=self.name, session_ref=session_ref, case_ref=case_ref)
            if not result.executed:
                refused = result.outcome
                break
            if not result.ok:
                errors.append(f"attempt {attempt}: "
                              f"{getattr(result.artifact, 'transport_outcome', '') or result.error}")
                continue
            resp = SimpleNamespace(status_code=result.status, text=result.body, headers=result.headers)
            completed += 1
            statuses[resp.status_code] = statuses.get(resp.status_code, 0) + 1
            if self._throttled(resp):
                return ValidationResult(
                    self.name, "not_confirmed", fc, confidence=0.2,
                    summary=f"Reset-answer guessing is limited at {where}: a throttle signal "
                            f"after {completed} wrong answer(s).",
                    evidence=f"Status distribution: {statuses}.")
            if not _rejected(resp):
                # Stop at once: the server took a wrong answer (or says nothing).
                return ValidationResult(
                    self.name, "not_confirmed", fc, confidence=0.4,
                    summary=f"Lead, not confirmed: {where} accepted wrong answer {completed} "
                            f"(HTTP {resp.status_code}, no rejection). The burst stopped there; "
                            f"the answer may not be checked at all.",
                    evidence="Every other field was the accepted capture's own, so the account's "
                             "password was set to the value it already had.",
                    manual_verification="Check by hand whether the reset verifies the answer.")
        if completed < 2 or refused or errors:
            why = "; ".join(([f"refused by the run ({refused})"] if refused else []) + errors[:3])
            return ValidationResult(
                self.name, "inconclusive", fc, confidence=0.0,
                summary=f"Reset-answer guessing check incomplete at {where}: {completed} of "
                        f"{allowed} wrong answer(s) answered" + (f" ({why})" if why else ""),
                evidence=f"Status distribution: {statuses}.")
        evidence = (f"{completed} different wrong answers for a run-owned account (redacted), "
                    f"every other field as captured; each rejected, none throttled "
                    f"(status distribution: {statuses}, burst ceiling {allowed}).")
        if self.confirm_reset_answer and completed >= self.min_attempts:
            return ValidationResult(
                self.name, "confirmed", fc, confidence=0.75,
                summary=f"No limit on reset-answer guessing at {where}: {completed} wrong answers "
                        f"in a row were each rejected with no throttle or lockout.",
                evidence=evidence,
                impact_hits=completed, impact_trials=allowed,
                impact_unit="wrong reset answers answered with no throttle or lockout")
        why = ("validators.rate_limit.confirm_reset_answer is off (set false in config)"
               if not self.confirm_reset_answer else
               f"only {completed} of min_attempts {self.min_attempts} attempts were allowed")
        return ValidationResult(
            self.name, "not_confirmed", fc, confidence=0.5,
            summary=f"Lead, not confirmed ({why}): {completed} wrong reset answers at {where} were "
                    f"each rejected with no throttle or lockout.",
            evidence=evidence, limitation=why,
            guardrail=self._clamped(allowed) if self.confirm_reset_answer else None,
            manual_verification="Confirm the reset answer can be guessed without limit for a "
                                "test account.")
