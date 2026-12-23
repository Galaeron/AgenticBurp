"""One-time credential reuse: TOTP codes and rotated refresh tokens.

R3a  otp_reuse (AV-OTP-REUSE-01; WSTG-ATHN-11, CWE-294). One TOTP code completes the
     second factor for more than one session. Input: a run identity whose declared login
     (role.login) carries a TOTP secret (business_flow_validator._totp_secret's keys) and
     a captured second-factor submission (a POST to a 2fa/mfa/totp/otp path whose body
     carries a 6-8 digit code). Each attempt is a fresh ephemeral session: the declared
     login (first factor), then the captured submission with the code and with every
     field the first factor answered under the same name (a tmpToken) substituted.
       - control: the read the leg judges by must deny an anonymous caller, and the
         first factor alone must not reach it;
       - positive control: a fresh code completes the second factor and the session
         reaches the authenticated read;
       - sequential reuse: the same code on a second fresh first-factor session;
       - concurrent reuse: N fresh first-factor sessions submit the next step's code
         together (TargetTransport.execute_burst; the leg waits for that step).
     Two or more authenticated sessions from one code confirm; the held control is the
     second use refused. Codes come only from the declared secret, one per step: never
     guessed, never brute-forced.
R3b  refresh_token_reuse (AV-REFRESH-REUSE-01; WSTG-SESS-07, CWE-613). A rotated refresh
     token still mints a working access token. Input: a run identity with a declared
     login whose answer carries a refresh token, and a captured refresh request (a POST
     carrying refresh_token, or grant_type=refresh_token). Login (the first token), refresh once (the
     positive control: the new access token reaches the authenticated read; the answer
     must rotate, or there is nothing to reuse), then present the first token again. Its
     access token reaching the read confirms; refused is the held control, and when the second token is
     then refused too the server revoked the family (named as a positive property). Also
     N concurrent refreshes of one fresh token: more than one working access token
     confirms. A family revocation may reach the run's own session for the identity: it
     is re-read afterwards and refreshed through the session manager's refresh support,
     or named LEFT REVOKED.

Gates (each refuses unsent): validators.one_time_credential.enabled (off by default),
validators.active_enabled and allow_mutating_replay (logins, submissions and refreshes are
POSTs), an explicit validators.mutating_ceiling_by_check.one_time_credential paying for
the case, and validators.max_burst_size >= 2 through authorize_burst for the concurrent
part (else that part is not sent and the result says so). Codes, tokens and passwords
are never logged or reported: the evidence names fields and statuses only.
"""
from __future__ import annotations

import asyncio
import json
import logging
import re
import secrets
import time
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlsplit

from harness import guardrails
from harness.models import Finding, HttpExchange
from . import effects as fx
from .base import ValidationResult, Validator
from .send_failures import attach_guardrail, ceiling_guardrail
from harness.flow_kinds import _leaves, _MFA_PATH, _parse
from .business_flow_support import _encode, _OTP_FIELD, _TOTP_SECRET_KEYS, _with, totp_code
from .write_integrity_support import _flat
from .readiness import Ready, Refusal

log = logging.getLogger(__name__)

LEG = "one_time_credential"
OTP_REUSE, REFRESH_REUSE = "otp_reuse", "refresh_token_reuse"
_CLASSES = {
    OTP_REUSE: {"otp_reuse", "totp_reuse", "otp_replay", "one_time_password_reuse",
                "2fa_code_reuse", "mfa_code_reuse", "totp_code_reuse"},
    REFRESH_REUSE: {"refresh_token_reuse", "refresh_token_replay", "refresh_reuse",
                    "rotated_refresh_token_reuse", "refresh_token_rotation"},
}
FINDING_CLASSES = frozenset(c for group in _CLASSES.values() for c in group) | frozenset(
    c.replace("_", " ") for group in _CLASSES.values() for c in group)
BURST_DEFAULT = 4
_REFRESH_FLAT = {"refreshtoken"}
_ACCESS_FLAT = ("accesstoken", "token", "idtoken", "authtoken", "jwt")
_CODE = re.compile(r"\d{6,8}")

# Patched by tests: the wall clock codes are computed against, and the wait.
_now = time.time
_sleep = asyncio.sleep


def _cls(text: str) -> str:
    return re.sub(r"[\s-]+", "_", (text or "").strip().lower())


def kind_for(vulnerability_class: str) -> str | None:
    raw = _cls(vulnerability_class)
    return next((k for k, names in _CLASSES.items() if raw in names), None)


def _code_paths(fields: dict) -> list:
    return [p for p, v in _leaves(fields) if _OTP_FIELD.match(_flat(p[-1]))
            and isinstance(v, (str, int)) and not isinstance(v, bool) and _CODE.fullmatch(str(v))]


def second_factor_shape(exchange: HttpExchange) -> str:
    """Why the capture is not a second-factor submission ("" when it is). No I/O."""
    if (exchange.method or "").upper() != "POST":
        return "needs a POST second-factor submission"
    if not _MFA_PATH.search(urlsplit(exchange.url).path):
        return "the path names no second factor (2fa, mfa, totp, otp)"
    fields, kind = _parse(exchange.request_body or "")
    if not kind or not _code_paths(fields):
        return "the body carries no 6-8 digit one-time code field"
    return ""


def _refresh_paths(fields: dict) -> list:
    return [p for p, v in _leaves(fields) if _flat(p[-1]) in _REFRESH_FLAT and isinstance(v, str)]


def refresh_shape(exchange: HttpExchange) -> str:
    """Why the capture is not a refresh request ("" when it is). No I/O."""
    if (exchange.method or "").upper() != "POST":
        return "needs a POST refresh request"
    fields, kind = _parse(exchange.request_body or "")
    if not kind or not (_refresh_paths(fields) or str(fields.get("grant_type", "")) == "refresh_token"):
        return "the body carries no refresh_token and no grant_type=refresh_token"
    return ""


def _secret(login) -> str:
    raw = getattr(getattr(login, "session", None), "login", None) or {}
    return next((str(raw[k]).strip() for k in _TOTP_SECRET_KEYS
                 if isinstance(raw.get(k), str) and raw[k].strip()), "")


def _logins(run, exchange, kind: str) -> list:
    from harness.run_context import ScopePolicy
    from .owned_login import owned_logins
    origin = ScopePolicy.origin_of(exchange.url)
    out = [lg for lg in owned_logins(run) if ScopePolicy.origin_of(lg.url) == origin]
    return [lg for lg in out if _secret(lg)] if kind == OTP_REUSE else out


def readiness(kind: str, exchange, run_context) -> tuple[str, str, str]:
    """(status, reason_code, reason) for the coverage drive; performs no I/O."""
    why = (second_factor_shape if kind == OTP_REUSE else refresh_shape)(exchange)
    if why:
        return "unsupported", "unsupported_boundary", why
    gate = getattr(run_context, "gate", None)
    if gate is None or not gate.config.allow_mutating_replay:
        return ("policy_denied", "mutating_policy_denied",
                "logins and submissions are POSTs: they need validators.allow_mutating_replay")
    if LEG not in (gate.config.mutating_ceiling_by_check or {}):
        return ("policy_denied", "mutating_policy_denied",
                "needs an explicit validators.mutating_ceiling_by_check.one_time_credential")
    if not _logins(run_context, exchange, kind):
        return ("needs_prerequisite", "missing_credentials",
                "no run identity on this origin has a declared login"
                + (" carrying a TOTP secret (role.login.totp_secret)" if kind == OTP_REUSE else ""))
    return "ready", "ready", "one-time credential reuse on a run-owned identity"


class _Case:
    def __init__(self, finding, exchange, kind, case_ref, login, read_url, headers):
        self.finding, self.exchange, self.kind, self.case_ref = finding, exchange, kind, case_ref
        self.login, self.read_url, self.headers = login, read_url, headers
        self.sids: list[str] = []
        self.sent: list = []
        self.notes: list[str] = []
        self.held: list = []      # G2a: guardrails that held a part of a partial run


class OneTimeCredentialValidator(Validator):
    name = LEG
    finding_classes = set(FINDING_CLASSES)
    active = True
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS, fx.BURST})
    mechanism_version = "1"

    @classmethod
    def readiness(cls, q):
        kind = kind_for(q.finding_class) or ""
        status, code, reason = readiness(kind, q.exchange, q.run_context)
        if status != "ready":
            return Refusal(status, code, reason)
        q.mechanism = f"one_time_credential.{kind}"
        return Ready(reason)

    def __init__(self, *, allowed_hosts=None, run_context=None, burst_size: int = BURST_DEFAULT,
                 totp_step: int = 30, totp_margin: float = 5.0, read_path: str = ""):
        self.allowed_hosts = list(allowed_hosts or [])
        self.run_context = run_context
        self.burst_size = max(2, int(burst_size or BURST_DEFAULT))
        self.totp_step = max(1, int(totp_step or 30))
        self.totp_margin = max(0.0, float(totp_margin))
        self.read_path = str(read_path or "")

    def applies(self, finding: Finding, exchange: HttpExchange) -> bool:
        kind = kind_for(finding.vulnerability_class)
        return kind is not None and not (second_factor_shape if kind == OTP_REUSE
                                         else refresh_shape)(exchange)

    def _result(self, status, case_or_fc, summary, **kw) -> ValidationResult:
        # The class is the harness's (the case's kind), never the label that routed it here.
        fc = case_or_fc.kind if isinstance(case_or_fc, _Case) else (kind_for(case_or_fc) or case_or_fc)
        return ValidationResult(self.name, status, fc, summary=summary, **kw)

    def _skip(self, fc: str, why: str, guardrail=None) -> ValidationResult:
        return self._result("skipped", fc, f"one_time_credential: {why}; nothing was sent",
                            guardrail=guardrail.to_dict() if guardrail else None)

    def _ceiling(self, case: _Case, need: int):
        """G2a: the ceiling guardrail behind a headroom refusal (as a dict)."""
        return ceiling_guardrail(self.run_context.gate, case.case_ref, self.name, need).to_dict()

    # -- inputs -----------------------------------------------------------------------

    def _read_url(self, login, exchange) -> str:
        """The authenticated read the leg judges sessions by: the identity's health probe,
        else a captured self-scoped GET (/me, /whoami ...), else the configured read_path."""
        from harness.run_context import ScopePolicy
        from harness.path_keys import is_self_read
        origin = ScopePolicy.origin_of(exchange.url)
        probe = getattr(login.session, "_probe", None)
        if probe is not None and probe.method == "GET" and ScopePolicy.origin_of(probe.url) == origin:
            return probe.url
        context = getattr(self.run_context, "experiment_context", None)
        for item in list((context.get("captured") if isinstance(context, dict) else None) or ())[:500]:
            def get(key, _item=item):
                return _item.get(key) if isinstance(_item, dict) else getattr(_item, key, None)
            url = str(get("url") or "")
            if (str(get("method") or "GET").upper() == "GET" and ScopePolicy.origin_of(url) == origin
                    and is_self_read(url)):
                return url
        return origin + self.read_path if self.read_path.startswith("/") else ""

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        fc, run = finding.vulnerability_class, self.run_context
        kind = kind_for(fc)
        if kind is None:
            return self._skip(fc, "no one-time credential class in this finding")
        if run is None:
            return self._skip(fc, "it needs the run's transport and registered identities")
        gate = run.gate.config
        if not gate.active_enabled or not gate.allow_mutating_replay:
            return self._skip(fc, "it runs only with validators.active_enabled and "
                                  "validators.allow_mutating_replay on (logins are POSTs)",
                              guardrails.make("mutating_replay_off" if gate.active_enabled else "active_disabled"))
        status, _code, why = readiness(kind, exchange, run)
        if status != "ready":
            return self._skip(fc, why, guardrails.from_readiness(
                {"status": status, "reason_code": _code, "reason": why}, LEG, gate_config=gate))
        if not run.scope.in_scope(exchange.url):
            return self._skip(fc, "the target is out of scope", guardrails.make("scope"))
        login = _logins(run, exchange, kind)[0]
        read_url = self._read_url(login, exchange)
        if not read_url:
            return self._skip(fc, "no authenticated read is known to judge a session by (the "
                                  "identity's health probe, a captured /me-style GET, or "
                                  "validators.one_time_credential.read_path)")
        from harness.security import is_identity_credential_header
        headers = {k: v for k, v in (exchange.request_headers or {}).items()
                   if not is_identity_credential_header(k)
                   and k.lower() not in {"host", "content-length", "cookie"}}
        case_ref = finding.finding_id or finding.case_id or "otc-" + secrets.token_hex(8)
        case = _Case(finding, exchange, kind, case_ref, login, read_url, headers)
        try:
            anon = await self._send(case, "GET", read_url)
            from .auth_sequence_support import _anonymous_denial
            denial = _anonymous_denial(anon.status or 0, anon.body or "",
                                       (anon.headers or {}).get("location", "") if anon.ok else "")
            if not anon.ok or not denial:
                return self._result("inconclusive", case,
                                    f"The read the leg judges sessions by ({urlsplit(read_url).path}) did "
                                    f"not deny an anonymous caller (HTTP {anon.status}), so reaching it "
                                    f"would prove nothing; no login was sent")
            case.notes.append(f"anonymous read denied ({denial})")
            result = await (self._otp(case) if kind == OTP_REUSE else self._refresh(case))
            for g in case.held:   # G2a: the part a guardrail held back (the summary names it)
                attach_guardrail(result, g, run_context=run, method=exchange.method, url=exchange.url,
                                 capability=self.name)
            return result
        finally:
            for sid in case.sids:
                await run.sessions.unregister(sid)

    # -- sending ----------------------------------------------------------------------

    def _session(self, case: _Case, headers: dict | None = None) -> str:
        from harness.run_context import ScopePolicy
        sid = "otc-" + secrets.token_hex(6)
        self.run_context.sessions.register(
            sid, sid, dict(headers or {}), allowed_origins=[ScopePolicy.origin_of(case.exchange.url)],
            role="negative-control", ephemeral=True)
        case.sids.append(sid)
        return sid

    async def _send(self, case: _Case, method: str, url: str, body=None, headers=None, sid=None):
        from harness.run_context import TypedRequest
        outcome = await self.run_context.executor().execute(
            TypedRequest(method, url, headers=dict(headers or {}), body=body),
            capability=self.name, session_ref=sid, case_ref=case.case_ref, max_redirects=0)
        if method != "GET":
            case.sent.append(outcome)
        return outcome

    def _headroom(self, case: _Case) -> int:
        return self.run_context.gate.mutating_headroom(case.case_ref, self.name)[0]

    def _burst(self, case: _Case, url: str, body: str) -> tuple[int, str]:
        """(copies, why not) of the concurrent part, clamped by the gate and the ceiling."""
        decision = self.run_context.gate.authorize_burst(
            validator_name=self.name, method="POST", url=url,
            requested_burst_size=self.burst_size, body=body)
        copies = int(decision.allowed_burst_size or 0) if decision.allowed else 0
        held = guardrails.burst_clamped(decision, max(self.burst_size, 2))
        if held is not None:
            case.held.append(held.to_dict())
        if copies < 2:
            return 0, ("not sent: the concurrent part needs validators.max_burst_size >= 2"
                       + ("" if decision.allowed else f" ({decision.reason})"))
        return copies, ""

    async def _authed(self, case: _Case, sid: str, headers: dict | None):
        """(reached, read outcome): the session reaches the authenticated read."""
        from harness.missing_auth_probe import _substantive
        from .auth_sequence_support import _anonymous_denial
        out = await self._send(case, "GET", case.read_url, headers=headers, sid=sid)
        reached = (out.ok and out.status is not None and 200 <= out.status < 300
                   and _substantive(out.status, out.body or "")
                   and not _anonymous_denial(out.status, out.body or "", ""))
        return reached, out

    @staticmethod
    def _bearer(outcome) -> dict:
        """{"Authorization": "Bearer ..."} for a token a 2xx answer hands out, else {}."""
        if not (outcome.ok and outcome.status is not None and 200 <= outcome.status < 300):
            return {}
        from .auth_sequence_support import _login_token
        import httpx
        minted = _login_token(SimpleNamespace(text=outcome.body or "",
                                              headers=httpx.Headers(outcome.headers or {})))
        return {"Authorization": f"Bearer {minted[1]}"} if minted else {}

    # -- R3a: TOTP code reuse -----------------------------------------------------------

    def _step(self, case: _Case) -> int:
        raw = getattr(case.login.session, "login", None) or {}
        for key in ("totp_step", "totp_period"):
            if str(raw.get(key) or "").isdigit():
                return max(1, int(raw[key]))
        return self.totp_step

    def _code(self, case: _Case, digits: int) -> tuple[str, int]:
        """(code, its step counter) from the declared secret, at the current time."""
        step, at = self._step(case), _now()
        return totp_code(_secret(case.login), at, digits=digits, step=step), int(at // step)

    async def _first_factor(self, case: _Case) -> tuple[str, object]:
        sid = self._session(case)
        out = await self._send(case, case.login.method, case.login.url, case.login.body(),
                               {"Content-Type": case.login.content_type}, sid)
        return sid, out

    def _submission(self, case: _Case, code: str, first) -> tuple[str, dict]:
        """(body, headers) of the captured second-factor submission for one session."""
        fields, kind = _parse(case.exchange.request_body or "")
        answered: dict = {}
        try:
            doc = json.loads(first.body or "")
        except (TypeError, ValueError):
            doc = None
        for path, value in _leaves(doc if isinstance(doc, dict) else {}):
            if isinstance(value, str) and value:
                answered.setdefault(_flat(path[-1]), value)
        codes = _code_paths(fields)
        for path, value in list(_leaves(fields)):
            if path in codes:
                fields = _with(fields, path, int(code) if isinstance(value, int) else code)
            elif isinstance(value, str) and _flat(path[-1]) in answered:
                fields = _with(fields, path, answered[_flat(path[-1])])
        return _encode(fields, kind), {**case.headers, **self._bearer(first)}

    async def _second_factor(self, case: _Case, sid: str, first, code: str):
        body, headers = self._submission(case, code, first)
        out = await self._send(case, "POST", case.exchange.url, body, headers, sid)
        return await self._authed(case, sid, self._bearer(out) or self._bearer(first))

    async def _otp(self, case: _Case) -> ValidationResult:
        fields, _kind = _parse(case.exchange.request_body or "")
        digits = len(str(dict(_leaves(fields))[_code_paths(fields)[0]]))
        step = self._step(case)
        if self._headroom(case) < 4:
            return self._result("skipped", case, "one_time_credential: the ceiling does not pay for the "
                                                 "positive control and the sequential reuse (4 POSTs); "
                                                 "nothing was sent", guardrail=self._ceiling(case, 4))
        sid_a, first_a = await self._first_factor(case)
        pre, _pre_out = await self._authed(case, sid_a, self._bearer(first_a))
        if pre:
            return self._result("inconclusive", case, "The first factor alone reached the authenticated "
                                                      "read, so the second factor gates nothing here (the "
                                                      "2FA-bypass check's question); no code was submitted")
        remaining = step - (_now() % step)
        if remaining < self.totp_margin:
            await _sleep(remaining + 0.05)   # never submit a code at the end of its step
        code, counter = self._code(case, digits)
        ok_a, read_a = await self._second_factor(case, sid_a, first_a, code)
        if not ok_a:
            return self._result("inconclusive", case,
                                f"Positive control failed: a fresh code from the declared TOTP secret did "
                                f"not reach the authenticated read (HTTP {read_a.status}); the secret may "
                                f"not be this account's, or the submission needs a value the first factor "
                                f"did not answer. No reuse was sent")
        sid_b, first_b = await self._first_factor(case)
        ok_b, read_b = await self._second_factor(case, sid_b, first_b, code)
        same_step = int(_now() // step) == counter
        evidence = [f"kind=otp_reuse; identity={case.login.label}; submit=POST {urlsplit(case.exchange.url).path}; "
                    f"read=GET {urlsplit(case.read_url).path}; " + "; ".join(case.notes),
                    f"positive control: a fresh code reached the read (HTTP {read_a.status})",
                    f"sequential reuse: {'reached' if ok_b else 'refused'} (read HTTP {read_b.status}"
                    f"{'' if same_step else ', the TOTP step rolled over before it was sent'})"]
        if ok_b:
            return self._confirm(case, "the same code completed the second factor for a second, fresh "
                                       "first-factor session sent after the first use", evidence,
                                 attack=read_b, baseline=read_a)
        concurrent = await self._otp_concurrent(case, digits, counter, evidence)
        if isinstance(concurrent, ValidationResult):
            return concurrent
        if not same_step:
            return self._result("inconclusive", case, "The second use was refused, but only after the TOTP "
                                                      "step rolled over, so the refusal may be the code's "
                                                      "expiry; " + concurrent, evidence="\n".join(evidence))
        return self._result("not_confirmed", case,
                            "One-time code reuse refused: the code that completed the second factor once "
                            "was refused for a second fresh first-factor session; " + concurrent,
                            control_outcome="control_held", evidence="\n".join(evidence)
                            ).with_artifacts(baseline=read_a, controls=[read_b])

    async def _otp_concurrent(self, case: _Case, digits: int, used_counter: int, evidence: list):
        """A confirmed result, or the text naming what the concurrent part showed."""
        copies, why = self._burst(case, case.exchange.url, case.exchange.request_body or "")
        if not copies:
            evidence.append("concurrent reuse: " + why)
            return f"the concurrent reuse was {why}"
        copies = min(copies, self._headroom(case) // 2)
        if copies < 2:
            case.held.append(self._ceiling(case, 4))
            evidence.append("concurrent reuse: not sent (the ceiling pays for fewer than 2 sessions)")
            return "the concurrent reuse was not sent (mutating ceiling)"
        firsts = [await self._first_factor(case) for _ in range(copies)]
        step = self._step(case)
        while int(_now() // step) <= used_counter or step - (_now() % step) < self.totp_margin:
            await _sleep(step - (_now() % step) + 0.05)   # an unused code: the next step's
        code, _counter = self._code(case, digits)
        from harness import transport_burst
        from harness.run_context import TypedRequest
        requests, refs = [], []
        for sid, first in firsts:
            body, headers = self._submission(case, code, first)
            requests.append(TypedRequest("POST", case.exchange.url, headers=headers, body=body))
            refs.append(sid)
        burst = await self.run_context.executor().execute_burst(
            requests, capability=self.name, session_refs=refs, case_ref=case.case_ref,
            sync=transport_burst.mode_for(self.run_context))
        case.sent.extend(burst)
        reads = []
        for (sid, first), out in zip(firsts, burst):
            reads.append(await self._authed(case, sid, self._bearer(out) or self._bearer(first)))
        reached = [r for ok, r in reads if ok]
        line = (f"concurrent reuse: {copies} fresh first-factor sessions submitted one code together "
                f"({self._mode(burst.dispatch)}); {len(reached)} reached the read")
        evidence.append(line)
        if len(reached) >= 2:
            return self._confirm(case, f"{len(reached)} of {copies} first-factor sessions that submitted "
                                       f"one code together each completed the second factor "
                                       f"({self._mode(burst.dispatch)})", evidence,
                                 attack=reached[1], baseline=reached[0])
        return (f"{copies} concurrent submissions of one code authenticated {len(reached)} session(s)"
                + ("" if reached else " (none: the burst proves nothing either way)"))

    @staticmethod
    def _mode(dispatch: dict) -> str:
        spread = dispatch.get("spread_ms")
        return (f"burst_sync {dispatch.get('mode')}"
                + (f", fell back: {dispatch['fallback']}" if dispatch.get("fallback") else "")
                + (f", release spread {spread:.3f} ms" if spread is not None else ""))

    def _confirm(self, case: _Case, what: str, evidence: list, *, attack, baseline) -> ValidationResult:
        label = "One-time code reuse confirmed" if case.kind == OTP_REUSE else "Refresh token reuse confirmed"
        tail = (" One TOTP code yielded more than one authenticated session."
                if case.kind == OTP_REUSE else "")
        return self._result("confirmed", case, f"{label}: {what}.{tail}" + self._residue(case),
                            confidence=0.9, evidence="\n".join(evidence)
                            ).with_artifacts(baseline=baseline, attack=attack)

    @staticmethod
    def _residue(case: _Case) -> str:
        return (" " + " ".join(n for n in case.notes if n.startswith(("LEFT", "The run's")))
                if any(n.startswith(("LEFT", "The run's")) for n in case.notes) else "")

    # -- R3b: refresh-token reuse -------------------------------------------------------

    @staticmethod
    def _tokens(outcome) -> tuple[str, str]:
        """(access token, refresh token) a 2xx answer carries; "" for each it lacks."""
        if not (outcome.ok and outcome.status is not None and 200 <= outcome.status < 300):
            return "", ""
        try:
            doc = json.loads(outcome.body or "")
        except (TypeError, ValueError):
            return "", ""
        leaves = [(_flat(p[-1]), v) for p, v in _leaves(doc if isinstance(doc, dict) else {})
                  if isinstance(v, str) and v]
        refresh = next((v for k, v in leaves if k in _REFRESH_FLAT), "")
        access = next((v for want in _ACCESS_FLAT for k, v in leaves if k == want), "")
        return access, refresh

    async def _use(self, case: _Case, refresh: str):
        """Present `refresh` in the captured request shape: (answer, reached, read, new refresh)."""
        fields, kind = _parse(case.exchange.request_body or "")
        for path in _refresh_paths(fields) or [("refresh_token",)]:
            fields = _with(fields, path, refresh)
        out = await self._send(case, "POST", case.exchange.url, _encode(fields, kind), case.headers)
        access, rotated = self._tokens(out)
        if not access:
            return out, False, None, rotated
        reached, read = await self._authed(case, self._session(case, {"Authorization": f"Bearer {access}"}), None)
        return out, reached, read, rotated

    async def _fresh_refresh(self, case: _Case) -> tuple[str, Any]:
        sid = self._session(case)
        out = await self._send(case, case.login.method, case.login.url, case.login.body(),
                               {"Content-Type": case.login.content_type}, sid)
        return self._tokens(out)[1], out

    async def _refresh(self, case: _Case) -> ValidationResult:
        if self._headroom(case) < 3:
            return self._result("skipped", case, "one_time_credential: the ceiling does not pay for a login, "
                                                 "a refresh and its reuse (3 POSTs); nothing was sent",
                                guardrail=self._ceiling(case, 3))
        r0, login_out = await self._fresh_refresh(case)
        evidence = [f"kind=refresh_token_reuse; identity={case.login.label}; refresh=POST "
                    f"{urlsplit(case.exchange.url).path}; read=GET {urlsplit(case.read_url).path}; "
                    + "; ".join(case.notes)]
        if not r0:
            return self._result("inconclusive", case, f"The declared login answered HTTP {login_out.status} "
                                                      f"with no refresh token in its body, so there is no "
                                                      f"token of the run's own to rotate; nothing else was sent")
        first, ok1, read1, r1 = await self._use(case, r0)
        evidence.append(f"positive control: refresh HTTP {first.status}, new access token "
                        f"{'reached' if ok1 else 'did not reach'} the read")
        if not ok1:
            return self._result("inconclusive", case, f"Positive control failed: one refresh (HTTP "
                                                      f"{first.status}) gave no access token that reaches the "
                                                      f"authenticated read; no reuse was sent",
                                evidence="\n".join(evidence))
        if not r1 or r1 == r0:
            return self._result("inconclusive", case, "The refresh answer does not rotate the refresh token "
                                                      "(no new one, or the same one), so presenting it again is "
                                                      "the server's design, not a reuse; nothing else was sent",
                                evidence="\n".join(evidence))
        again, ok2, read2, _r2 = await self._use(case, r0)
        evidence.append(f"reuse of the rotated token: HTTP {again.status}, "
                        f"{'its access token reached the read' if ok2 else 'refused or no working access token'}")
        if ok2:
            return self._confirm(case, "the refresh token the server had rotated was accepted again and its "
                                       "new access token reached the authenticated read", evidence,
                                 attack=read2, baseline=read1)
        revoked = ""
        if self._headroom(case) < 1:
            case.held.append(self._ceiling(case, 4))
        else:
            family, ok3, _read3, _r3 = await self._use(case, r1)
            revoked = ("revoked" if family.ok and family.status is not None and 400 <= family.status < 500
                       else "kept" if ok3 else "")
            evidence.append(f"rotated successor after the reuse: HTTP {family.status}")
            if revoked == "revoked":
                await self._identity_after_revocation(case, evidence)
        concurrent = await self._refresh_concurrent(case, evidence)
        if isinstance(concurrent, ValidationResult):
            return concurrent
        family_note = (" The server also revoked the token family on reuse (its rotated successor was "
                       "refused afterwards): a positive security property." if revoked == "revoked" else "")
        return self._result("not_confirmed", case,
                            "Refresh token reuse refused: after rotation the old refresh token was refused "
                            "(HTTP " + str(again.status) + "); " + concurrent + "." + family_note
                            + self._residue(case),
                            control_outcome="control_held", evidence="\n".join(evidence)
                            ).with_artifacts(baseline=read1, controls=[again])

    async def _refresh_concurrent(self, case: _Case, evidence: list):
        copies, why = self._burst(case, case.exchange.url, case.exchange.request_body or "")
        if not copies:
            evidence.append("concurrent refresh: " + why)
            return f"the concurrent refresh was {why}"
        copies = min(copies, self._headroom(case) - 1)
        if copies < 2:
            case.held.append(self._ceiling(case, 3))
            evidence.append("concurrent refresh: not sent (the ceiling pays for fewer than 2 copies)")
            return "the concurrent refresh was not sent (mutating ceiling)"
        token, out = await self._fresh_refresh(case)
        if not token:
            evidence.append(f"concurrent refresh: not sent (the fresh login answered HTTP {out.status} "
                            f"with no refresh token)")
            return "the concurrent refresh was not sent (no fresh refresh token)"
        fields, kind = _parse(case.exchange.request_body or "")
        for path in _refresh_paths(fields) or [("refresh_token",)]:
            fields = _with(fields, path, token)
        from harness import transport_burst
        from harness.run_context import TypedRequest
        burst = await self.run_context.executor().execute_burst(
            [TypedRequest("POST", case.exchange.url, headers=dict(case.headers), body=_encode(fields, kind))
             for _ in range(copies)], capability=self.name, case_ref=case.case_ref,
            sync=transport_burst.mode_for(self.run_context))
        case.sent.extend(burst)
        reached = []
        for out in burst:
            access, _r = self._tokens(out)
            if access:
                ok, read = await self._authed(case, self._session(case, {"Authorization": f"Bearer {access}"}),
                                              None)
                if ok:
                    reached.append(read)
        evidence.append(f"concurrent refresh: {copies} copies of one token together "
                        f"({self._mode(burst.dispatch)}); {len(reached)} working access token(s)")
        if len(reached) >= 2:
            return self._confirm(case, f"{copies} concurrent refreshes of one rotating refresh token gave "
                                       f"{len(reached)} working access tokens ({self._mode(burst.dispatch)})",
                                 evidence, attack=reached[1], baseline=reached[0])
        return f"{copies} concurrent refreshes of one token gave {len(reached)} working access token(s)"

    async def _identity_after_revocation(self, case: _Case, evidence: list) -> None:
        """A family revocation may reach the run's own session for this identity: re-read it,
        refresh it through the session manager's refresh support, or name it LEFT REVOKED."""
        session = case.login.session
        if not any(k.lower() in ("authorization", "cookie") for k in (session.headers or {})):
            return
        ok, _out = await self._authed(case, session.session_id, None)
        if ok:
            return
        fresh = None
        if session._refresh_fn is not None:
            try:
                fresh = await session._refresh_fn()
            except Exception:  # boundary: a failed refresh is noted as an invalidated session
                fresh = None
        if isinstance(fresh, dict) and fresh:
            self.run_context.sessions.replace_headers(session.session_id, fresh)
            case.notes.append(f"The run's own session for {case.login.label} was invalidated by the family "
                              f"revocation and refreshed through its declared login.")
            evidence.append("run identity session: refreshed after the revocation")
            return
        case.notes.append(f"LEFT REVOKED: the run's own session for {case.login.label} no longer reaches the "
                          f"read after the family revocation and could not be refreshed.")
        evidence.append("run identity session: LEFT REVOKED")
        log.warning("one_time_credential: the run's session for %s LEFT REVOKED", case.login.label)
