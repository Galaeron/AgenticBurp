"""auth_sequence's two account checks that end in a comparison: whether a registration
really accepted a weak password, and whether an existing and an unknown account are
answered differently. The checks' other steps stay in auth_sequence_validator."""
from __future__ import annotations

import json
import re
import secrets
from dataclasses import dataclass
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlsplit

import httpx

from harness import guardrails
from harness.access_shown import agrees_with_pair, refusal
from harness.control_outcome import CONTROL_HELD
from harness.intermediary_block import throttled
from harness.safety_gate import GatedAsyncClient, SafetyGateBlocked
from .auth_sequence_support import (
    _encode, _find_key, _json_doc, _LOGIN_WORDS, _login_token, _mask_echo, _parse_body, _PASS_KEYS,
    _REGISTRATION_WORDS, _session_cookies, _USER_KEYS, _WEAK_PASSWORD)
from .base import ValidationResult

_POLICY = re.compile(r"weak|too short|at least \d+|minimum|complexity|policy|strength|invalid password", re.I)
_NUMBER = re.compile(r"\d+(?:\.\d+)?")
_CREATED_WORDS = frozenset({"ok", "success", "created", "registered", "succeeded"})


def client(leg) -> GatedAsyncClient:
    return GatedAsyncClient(leg.run_context.gate, leg.name, run_context=leg.run_context, case_ref=leg.case_ref,
                            timeout=leg.timeout, follow_redirects=False, verify=False)


# --- username enumeration -----------------------------------------------------
def enum_differs(case) -> bool | None:
    """Whether the existing account is answered differently from an unknown one.
    `case.r_control`, a second unknown account's answer, shows what varies anyway: None
    when the two unknown accounts are answered so differently that nothing is stable."""
    control = case.r_control
    if control is None:
        return case.vstatus != case.istatus or case.vmask.strip() != case.imask.strip()
    if control.status_code != case.istatus:
        return None
    if case.vstatus != case.istatus:
        return True
    unknown = (case.imask, _mask_echo(control.text or "", case.control_user))
    same = agrees_with_pair(case.vmask, *unknown)
    if same is not False or case.r_again is None:
        return None if same is None else not same
    # The other way round: a short number may agree between two answers by chance, so what
    # varies between two answers for the existing account decides nothing either.
    if case.r_again.status_code != case.vstatus:
        return None
    known = (case.vmask, _mask_echo(case.r_again.text or "", case.valid_user))
    fits = [agrees_with_pair(body, *known) for body in unknown] + [agrees_with_pair(known[1], *unknown)]
    if None in fits or any(fits):
        return None if None in fits else False
    # Only numbers differ (a duration, a counter): too little to call either way.
    return None if len({_NUMBER.sub("#", b) for b in (case.vmask, case.imask)}) == 1 else True


# --- weak password --------------------------------------------------------------
@dataclass
class _LoginShape:
    method: str
    url: str
    fields: dict
    kind: str
    user_key: str
    pass_key: str


def _login_shape(run, exchange) -> _LoginShape | None:
    """The login of this application: a run identity's declared one, else a captured one."""
    from harness.run_context import ScopePolicy
    from .owned_login import owned_logins
    origin = ScopePolicy.origin_of(exchange.url)
    for login in owned_logins(run):
        if ScopePolicy.origin_of(login.url) == origin:
            return _LoginShape(login.method, login.url, dict(login.fields), login.kind,
                               login.user_key, login.pass_key)
    context = getattr(run, "experiment_context", None)
    captured = (context.get("captured") if isinstance(context, dict) else None) or ()
    for item in list(captured)[:500]:
        def get(name, _item=item):
            return _item.get(name) if isinstance(_item, dict) else getattr(_item, name, None)
        url, method = str(get("url") or ""), str(get("method") or "").upper()
        path = urlsplit(url).path.lower()
        if (method != "POST" or ScopePolicy.origin_of(url) != origin
                or not any(w in path for w in _LOGIN_WORDS) or any(w in path for w in _REGISTRATION_WORDS)):
            continue
        shaped: Any = SimpleNamespace(request_body=get("request_body") or "",
                                      request_headers=dict(get("request_headers") or {}))
        fields, kind = _parse_body(shaped)
        user, password = _find_key(fields, _USER_KEYS), _find_key(fields, _PASS_KEYS)
        if user and password:
            return _LoginShape(method, url, dict(fields), kind, user, password)
    return None


def _says_created(status: int, body: str) -> bool:
    """The registration's own answer says the account exists: 201, or a JSON success."""
    if status == 201:
        return True
    doc = _json_doc(body)
    return isinstance(doc, dict) and any(
        (str(k).lower() in ("ok", "success", "created", "registered") and v is True)
        or (str(k).lower() in ("status", "result", "state") and str(v).lower() in _CREATED_WORDS)
        for k, v in doc.items())


async def _logs_in(leg, exchange, login: _LoginShape, name: str) -> str:
    """How the throwaway account's login differs from the same login with a wrong
    password ("" when it does not log in)."""
    headers = {"Content-Type": "application/json" if login.kind == "json" else "application/x-www-form-urlencoded"}

    async def attempt(password):
        fields = {**login.fields, login.user_key: name, login.pass_key: password}
        async with client(leg) as http:
            return await leg._send(http, login.method, login.url, headers, _encode(fields, login.kind))

    def session(resp) -> str:
        if resp.status_code >= 400 or (resp.status_code < 300 and refusal(resp.status_code, resp.text or "")):
            return ""
        if _login_token(resp) is not None:
            return "a token"
        return "a session cookie" if _session_cookies(resp.headers.get_list("set-cookie")) else ""
    got = session(await attempt(_WEAK_PASSWORD))
    if got and not session(await attempt("wrongpw_" + secrets.token_hex(4))):
        return got
    return ""


def weak_registration(exchange) -> tuple[dict, str, str | None, str | None] | None:
    """(fields, kind, name field, e-mail field) of the captured registration for a new
    throwaway account with the weak password; None without a password field."""
    fields, kind = _parse_body(exchange)
    pkey = _find_key(fields, _PASS_KEYS)
    if not pkey:
        return None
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
    ek = _find_key(fields, ("email",))
    if ek and ek != ukey:
        probe[ek] = f"qaprobe{nonce}@example.com"
    return probe, kind, ukey, ek


async def judge_weak_password(leg, exchange, registration, resp) -> ValidationResult:
    """The registration's answer, and a login with the new account when that answer
    does not itself say the account was created."""
    fc, (probe, _kind, ukey, ek) = "weak_password", registration
    status, body = resp.status_code, resp.text or ""
    path = urlsplit(exchange.url).path
    if throttled(status):
        return ValidationResult(leg.name, "inconclusive", fc, confidence=0.0,
                                summary=f"Weak password policy not tested: {throttled(status)}.")
    rejected = _POLICY.search(body[:400])
    if rejected or not 200 <= status < 400 or (status < 300 and refusal(status, body)):
        # Held only when the policy rejection itself was observed; a bare
        # refusal without a policy message may be a broken request.
        return leg._not(f"weak password rejected or not accepted (HTTP {status})", fc,
                        CONTROL_HELD if rejected else "")
    proof = "the answer says the account was created" if _says_created(status, body) else ""
    held = None   # the guardrail that refused the login
    login = None if proof else _login_shape(leg.run_context, exchange)
    if login is not None and ukey:
        names = [str(probe[k]) for k in (ukey, ek) if k]
        wants_email = "@" in str(login.fields.get(login.user_key) or "")
        name = next((n for n in names if ("@" in n) == wants_email), names[0])
        try:
            session = await _logs_in(leg, exchange, login, name)
        except SafetyGateBlocked as e:
            session, held = "", guardrails.from_authorization(e.decision)
        except httpx.HTTPError:
            session = ""
        if session:
            proof = (f"the new account then logged in with it at {urlsplit(login.url).path} (it got {session}; "
                     f"a wrong password did not)")
    if proof:
        return ValidationResult(
            leg.name, "confirmed", fc, confidence=0.8,
            summary=f"Weak password policy confirmed: '{_WEAK_PASSWORD}' accepted at {path}.",
            evidence=f"Registering with password '{_WEAK_PASSWORD}' returned HTTP {status} with no "
                     f"strength/complexity rejection, and {proof} -- the endpoint enforces no meaningful "
                     f"password policy.")
    return ValidationResult(
        leg.name, "inconclusive", fc, confidence=0.0,
        summary=f"Weak password policy not decided at {path}: the registration answered HTTP {status}, but "
                + ("the throwaway account did not log in with that password (it may need activation)."
                   if login is not None else "nothing shows that the account was created."),
        evidence=json.dumps({"registration_status": status, "login_tried": login is not None}),
        manual_verification=f"Register an account with the password '{_WEAK_PASSWORD}' and log in with it.",
        guardrail=held.to_dict() if held else None)
