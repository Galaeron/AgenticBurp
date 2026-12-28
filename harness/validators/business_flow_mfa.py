"""2FA disabled without its step-up secret: BusinessFlowValidator's mfa_disable_stepup check.

Moved verbatim out of business_flow_validator.py. `_MfaDisableMixin` reads the 2FA status, sends
the captured disable request with its step-up field dropped or wrong, and turns 2FA back on with
the run's own captured enable request. It holds no gate, scope or client code: every request goes
through the validator's `_send`, every write is paid for through its `_headroom`.
"""
from __future__ import annotations

import re
import secrets
import string
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from harness.access_shown import refusal
from harness.flow_kinds import (_leaves, _like, _MFA_OFF_PATH, _MFA_PATH, _parse, _STEP_UP,
                                _WRITE_METHODS)
from .base import ValidationResult
from .business_flow_support import (_Case, _doc, _encode, _get, _MFA_ON_PATH, _ok, _origin, _OTP_FIELD,
                                    _path, _read_state, _TOTP_SECRET_KEYS, _with, totp_code)
from .client_trust_validator import _flat


@dataclass
class _MfaTrace:
    """What the disable attempts of one case showed so far."""
    tried: list[tuple[str, Any, bool | None]] = field(default_factory=list)     # label, answer, status read
    hit: tuple[str, Any] | None = None      # the variant that switched 2FA off, and its answer
    repeated: bool = False                  # it did so again from the restored state
    undecided: str = ""                     # why no variant decides the case
    restore: str = ""                       # how 2FA was turned back on


def _accepted(outcome) -> bool:
    """The application took the write: a 2xx that does not say otherwise, or a redirect."""
    if _ok(outcome):
        return not refusal(outcome.status, outcome.body or "")
    status = getattr(outcome, "status", None)
    return bool(getattr(outcome, "ok", False)) and status in (302, 303)


class _MfaDisableMixin:
    """BusinessFlowValidator's 2FA-disable check (see the module docstring)."""
    if TYPE_CHECKING:   # BusinessFlowValidator's own members
        mfa_status_reads: Any
        read_backs: Any
        _plan_reads: Any
        _send: Any
        _captured: Any
        _mine: Any
        _skip: Any
        _headroom: Any
        _ceiling: Any
        _result: Any
        _residue_text: Any
        _restored: Any

    def _wants_mfa(self, url, doc) -> bool:
        state = _read_state(doc)
        return bool(_MFA_PATH.search(_path(url)) and state is not None and state.mfa is not None)

    def _mfa_reads(self, case: _Case) -> list[str]:
        origin = _origin(case.exchange.url)
        declared = [p if str(p).lower().startswith("http") else origin + str(p).split(None, 1)[-1]
                    for p in self.mfa_status_reads]
        saved, self.read_backs = self.read_backs, ()
        try:
            return list(dict.fromkeys(declared + self._plan_reads(case, self._wants_mfa)))[:2]
        finally:
            self.read_backs = saved

    async def _mfa_status(self, case: _Case):
        for url in case.reads:
            state = _read_state(_doc(await self._send(case, "GET", url)))
            if state is not None and state.mfa is not None:
                return state.mfa, url
        return None, ""

    def _enable_request(self, case: _Case):
        """The actor's own captured 2FA-enable write that succeeded, or None."""
        for item in reversed(self._captured()):
            method = str(_get(item, "method") or "").upper()
            url = str(_get(item, "url") or "")
            status = _get(item, "response_status")
            if (method in _WRITE_METHODS and self._mine(case, item) and _MFA_PATH.search(_path(url))
                    and _MFA_ON_PATH.search(_path(url)) and not _MFA_OFF_PATH.search(_path(url))
                    and status is not None and 200 <= int(status) < 300):
                return method, url, _get(item, "request_body") or None, _get(item, "request_headers") or {}
        return None

    async def _mfa(self, case: _Case) -> ValidationResult:
        case.reads = self._mfa_reads(case)
        actor: Any = case.actor
        who = actor.name or actor.principal_id
        if not case.reads:
            return self._skip(case.finding.vulnerability_class,
                              "no 2FA status read was captured for this identity or declared in "
                              "validators.business_flow.mfa_status_reads")
        steps = [p for p, _v in _leaves(case.fields) if _STEP_UP.match(_flat(p[-1]))]
        variants = [("the step-up field(s) " + ", ".join(".".join(map(str, p)) for p in steps) + " dropped",
                     self._without(case.fields, steps, drop=True)),
                    ("wrong step-up value(s)", self._without(case.fields, steps, drop=False))]
        # A disable and its re-enable, twice: the repeat starts from the restored state.
        # Without an enable request nothing can be restored, so there is no repeat to pay for.
        need = 4 if self._enable_request(case) is not None else 2
        if self._headroom(case) < need:
            return self._skip(case.finding.vulnerability_class,
                              f"the business_flow ceiling does not pay for a disable attempt, its "
                              f"re-enable and the repeat ({need} writes)", self._ceiling(case, need, None))
        status, read_url = await self._mfa_status(case)
        if status is not True:
            return self._result("inconclusive", case,
                                f"business_flow not decided: the status read does not show 2FA enabled on "
                                f"{who} ({'unreadable' if status is None else 'disabled'}); enabling it "
                                f"needs a secret, so nothing was written")
        trace = _MfaTrace()
        for label, fields in variants:
            if self._headroom(case) < need:
                case.notes.append(f"{label} not sent: the ceiling does not pay for it and its repeat")
                self._ceiling(case, need, "the remaining disable variants")
                break
            await self._mfa_variant(case, who, label, fields, trace)
            if trace.hit is not None or trace.undecided:
                break
        return self._mfa_verdict(case, who, read_url, trace)

    async def _mfa_attempt(self, case: _Case, label: str, fields: dict, trace: _MfaTrace) -> str:
        """One tampered disable and the status read after it: "off" when the application
        accepted it and 2FA is off, "other" when 2FA is off although this request was not
        accepted (something else switched it off), "held" when it is still on, else "unread"."""
        outcome = await self._send(case, case.exchange.method, case.exchange.url,
                                   _encode(fields, case.body_kind))
        now, _u = await self._mfa_status(case)
        trace.tried.append((label, outcome, now))
        if now is None:
            return "unread"
        if now:
            return "held"
        return "off" if _accepted(outcome) else "other"

    async def _mfa_variant(self, case: _Case, who: str, label: str, fields: dict, trace: _MfaTrace) -> None:
        """Try one variant; a status that reads "disabled" is restored and the variant repeated."""
        first = await self._mfa_attempt(case, label, fields, trace)
        if first == "held":
            return
        if first == "unread":
            trace.undecided = "a disable attempt or its status read got no answer"
            return
        outcome = trace.tried[-1][1]
        trace.restore = await self._mfa_restore(case, who)
        if not trace.restore:
            if first == "off":
                trace.hit, trace.repeated = (label, outcome), False
            else:
                trace.undecided = "2FA went off although the disable request was not accepted"
            return
        second = await self._mfa_attempt(case, label, fields, trace)
        if second in ("off", "other"):
            trace.restore = await self._mfa_restore(case, who)
        if first == second == "off":
            trace.hit, trace.repeated = (label, outcome), True
        elif not (first == "other" and second == "held"):
            trace.undecided = ("the disable attempt and its repeat from the restored state did not agree, "
                               "so something else may be changing this account's 2FA")

    def _mfa_verdict(self, case: _Case, who: str, read_url: str, trace: _MfaTrace) -> ValidationResult:
        sent = "; ".join(f"{label} -> " + (f"HTTP {o.status}" if o is not None and o.status is not None
                                           else getattr(o, "outcome", "not sent"))
                         + f", status read {'disabled' if now is False else 'enabled' if now else 'unreadable'}"
                         for label, o, now in trace.tried)
        evidence = (f"{case.exchange.method.upper()} {_path(case.exchange.url)} as {who}; status read "
                    f"{_path(read_url)} showed 2FA enabled first: {sent}."
                    + (" " + "; ".join(case.notes) if case.notes else ""))
        if trace.hit is not None:
            label, outcome = trace.hit
            again = ("The repeat from the restored state did the same. " if trace.repeated else
                     "It could not be repeated, because 2FA could not be turned back on. ")
            return self._result("confirmed", case,
                                f"2FA disabled without the step-up secret: the disable request with {label} "
                                f"was accepted (HTTP {outcome.status}) and the status read-back shows 2FA "
                                f"off for {who}. {again}{trace.restore}" + self._residue_text(case),
                                confidence=0.9 if trace.repeated else 0.75,
                                evidence=evidence).with_artifacts(attack=outcome)
        if trace.undecided or not trace.tried:
            return self._result("inconclusive", case,
                                f"business_flow not decided: {trace.undecided or 'nothing was sent'}. "
                                f"{trace.restore}" + self._residue_text(case), evidence=evidence)
        return self._result("not_confirmed", case,
                            f"The 2FA disable requires its step-up secret: with it dropped or wrong, "
                            f"the status read-back still shows 2FA enabled for {who}.",
                            evidence=evidence).with_artifacts(attack=trace.tried[0][1])

    @staticmethod
    def _without(fields: dict, steps, *, drop: bool) -> dict:
        out = fields
        for p in steps:
            original = None
            cur: Any = fields
            for k in p:
                cur = cur.get(k) if isinstance(cur, dict) else None
            original = cur
            wrong = ("".join(secrets.choice(string.digits) for _ in range(len(str(original))))
                     if str(original).isdigit() else "wrong-" + secrets.token_hex(4))
            out = _with(out, p, wrong, drop=drop)
        return out

    async def _mfa_restore(self, case: _Case, who: str) -> str:
        enable = self._enable_request(case)
        if enable is None:
            case.left.append(f"2FA LEFT DISABLED on the run-owned identity {who}: the run holds no captured "
                             f"enable request to turn it back on; re-enable it by hand")
            return ""
        if self._headroom(case) < 1:
            case.left.append(f"2FA LEFT DISABLED on {who}: the ceiling left no write for the re-enable")
            return ""
        method, url, body, hdrs = enable
        from harness.security import is_identity_credential_header
        headers = {k: v for k, v in hdrs.items()
                   if not is_identity_credential_header(k) and k.lower() not in {"host", "content-length"}}
        secret = self._totp_secret(case)
        fields, kind = _parse(body or "")
        code_paths = [p for p, v in _leaves(fields) if _OTP_FIELD.match(_flat(p[-1]))
                      and isinstance(v, (str, int)) and not isinstance(v, bool)
                      and re.fullmatch(r"\d{6,8}", str(v))]
        fresh = bool(secret and code_paths and kind)
        if fresh:
            try:
                # R11-7c: a fresh one-time code from the identity's declared secret,
                # computed just before the send. Neither is logged nor reported.
                for p in code_paths:
                    original = dict(_leaves(fields))[p]
                    code = totp_code(secret, digits=len(str(original)))
                    fields = _with(fields, p, _like(original, int(code)) if isinstance(original, int) else code)
                body = _encode(fields, kind)
            except (ValueError, TypeError):
                fresh = False
                case.notes.append("the declared TOTP secret is not valid base32, so no fresh code "
                                  "was computed")
        outcome = await self._send(case, method, url, body, headers, cleanup=True,
                                   restore_ref=f"{case.case_ref}:business_flow_mfa")
        now, _u = await self._mfa_status(case)
        how = ("replaying the run's captured enable request with a fresh one-time code from the "
               "identity's declared TOTP secret" if fresh else "replaying the run's captured enable request")
        if now is True:
            self._restored([o for o in case.sent], f"business_flow re-enabled 2FA on {who}, verified on "
                                                   f"the status read")
            case.sent = []
            return f"2FA was re-enabled by {how} and verified."
        if fresh:
            hint = ("the declared TOTP secret may not be this account's, or the setup needs a "
                    "server-issued value the capture no longer holds")
        elif code_paths:
            hint = ("it carries a one-time code; declare the identity's role.login.totp_secret so "
                    "the leg can compute a fresh one")
        else:
            hint = "it may need a fresh one-time code"
        case.left.append(f"2FA LEFT DISABLED on the run-owned identity {who}: {how} answered HTTP "
                         f"{getattr(outcome, 'status', None)} and the status still reads "
                         f"{'disabled' if now is False else 'unreadable'} ({hint}); re-enable it by hand")
        return ""

    @staticmethod
    def _totp_secret(case: _Case) -> str:
        """The TOTP secret the identity's declared login carries (role.login), or ""."""
        login = getattr(case.actor, "login", None) or {}
        for key in _TOTP_SECRET_KEYS:
            value = login.get(key) if isinstance(login, dict) else None
            if isinstance(value, str) and value.strip():
                return value.strip()
        return ""
