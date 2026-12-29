"""Passkeys that are not checked (validators.session_identity.passkeys; WebAuthn level 2, 7.2; from memory).

A key the test makes itself (passkey_key.py) is registered by an account of the run through the captured
flow. Its logins then depart from the right one in one point each: a wrong signature, a challenge that was
used before, another origin, another RP ID, no user verification where the server asked for it, and the
credential id of a second account of the run. A signature counter that goes back is an observation: the
specification leaves the answer to the server, and a counter that is always zero is allowed.

CWE-287 (Improper Authentication); the used challenge is CWE-294 (Authentication Bypass by Capture-replay).
Without a captured registration and login by passkey nothing is sent.

Confirmed when such a login gives the session of the account (session_owner.py), SESSIONS times, and the
same request with a wrong signature gives none as often, in a secret random order. The sessions are then
read READ_REPEATS times a side. A server that lets logins through by chance passes at most once in 64 a
point; one whose pages answer by chance or by turns, once in 12,870.
"""
from __future__ import annotations

import json
import secrets
from collections.abc import Awaitable, Callable, Iterator
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from harness import private_sends
from harness.models import Finding, HttpExchange
from harness.run_context_scope import ScopePolicy
from . import effects as fx
from .base import ValidationResult, artifact_id_of
from .owned_login import OwnedLogin
from .passkey_key import Passkey, b64, unb64
from .probe_inputs import captured, json_object
from .probe_leg import Sender, Stopped
from .random_order import random_order
from .run_visitor import SESSIONS, IdentityLeg, Visitor, end_sign, logins_at, plain_headers, reads_follow, where
from .session_owner import MISSING, SessionOwner

_ELSEWHERE = "elsewhere.invalid"
_OURS = frozenset({"id", "rawId", "clientDataJSON", "attestationObject", "authenticatorData", "signature"})
_USER_FIELD = ("username", "user", "email", "login", "userName")
SIGNATURE, CHALLENGE, ORIGIN, RP, VERIFICATION, FOREIGN, COUNTER, RIGHT = (
    "a wrong signature", "a challenge that was used before", "another origin", "another RP ID",
    "no user verification, which the server asked for", "the credential id of another account", "a counter that goes back", "the right one")


def _dicts(value: Any, depth: int = 0) -> Iterator[dict]:
    if isinstance(value, dict) and depth < 6:
        yield value
        for inner in value.values():
            yield from _dicts(inner, depth + 1)


def _options(exchange: HttpExchange) -> dict | None:
    """The object with the challenge in a captured answer."""
    return next((d for d in _dicts(json_object(exchange.response_body)) if isinstance(d.get("challenge"), str)), None)


def _sends(exchange: HttpExchange, name: str) -> bool:
    return (exchange.method or "").upper() == "POST" and any(name in d for d in _dicts(json_object(exchange.request_body)))


@dataclass
class Flow:
    """The four captured requests of a passkey's life."""
    register_options: HttpExchange
    register: HttpExchange
    login_options: HttpExchange
    login: HttpExchange

    @property
    def origin(self) -> str:
        client = next((d["clientDataJSON"] for d in _dicts(json_object(self.login.request_body))
                       if isinstance(d.get("clientDataJSON"), str)), "")
        try:
            said = json.loads(unb64(client)).get("origin")
        except (ValueError, AttributeError):
            said = ""
        return said or ScopePolicy.origin_of(self.login.url)


def flow_of(exchange: HttpExchange, held: list[HttpExchange]) -> Flow | None:
    here = [c for c in [exchange, *held] if ScopePolicy.origin_of(c.url) == ScopePolicy.origin_of(exchange.url)]
    if not (_sends(exchange, "authenticatorData") or _options(exchange)):
        return None

    def first(test: Callable[[HttpExchange], bool]) -> HttpExchange | None:
        return next(filter(test, here), None)
    parts = (first(lambda c: "pubKeyCredParams" in (_options(c) or {})), first(lambda c: _sends(c, "attestationObject")),
             first(lambda c: _options(c) is not None and "pubKeyCredParams" not in (_options(c) or {})),
             first(lambda c: _sends(c, "authenticatorData")))
    return Flow(*parts) if all(parts) else None     # type: ignore[arg-type]


def _filled(template: Any, ours: dict[str, str], fresh: dict[str, Any], old: dict[str, Any]) -> Any:
    """The captured body with our fields, and with what the newest options answer gave under the same name."""
    if isinstance(template, dict):
        return {k: ours[k] if k in ours else _filled(v, ours, fresh, old) if isinstance(v, (dict, list))
                else fresh[k] if k in fresh and v == old.get(k) else v
                for k, v in template.items() if k != "userHandle"}
    if isinstance(template, list):
        return [_filled(v, ours, fresh, old) for v in template]
    return template


@dataclass
class Person:
    login: OwnedLogin
    owner: SessionOwner
    visitor: Visitor
    key: Passkey | None = None


@dataclass
class Try:
    way: str
    worked: bool
    out: Any
    check: Callable[[], Awaitable[bool]] = field(repr=False)


class PasskeyValidator(IdentityLeg):
    name = "passkey"
    finding_class = "passkey_bypass"
    finding_classes = {"passkey_bypass", "passkey bypass", "webauthn bypass", "webauthn_bypass"}
    cwe = "CWE-287"
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS})
    mechanism_version = "1"
    # The examination: one account signs in and registers (3), seven logins of 2 requests. The proof, counted
    # on its own as oauth_flow's is: the second account's 3, five logins, 2 removals. So at most 32 in a run.
    least_writes = 3 + 2 * 7

    @classmethod
    def readiness(cls, q):
        from .readiness import Refusal
        if flow_of(q.exchange, captured(q.run_context)) is None:
            return Refusal("unsupported", "unsupported_boundary", "needs a captured registration and login by passkey")
        return cls.writes_refusal(q)

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        flow = flow_of(exchange, captured(self.run_context))
        if flow is None:
            return self._skip("the captures hold no passkey registration and login")
        if held := self._held_back(finding, exchange):
            return held
        logins = logins_at(self.run_context, exchange)
        if not logins:
            return self._skip("no account of the run has a declared login here, so no key can be registered")
        if not self._once(ScopePolicy.origin_of(exchange.url)):
            return self._skip("the passkeys of this application already have their verdict in this run")
        sender, keeper = self._open(finding, exchange), private_sends.Keeper()
        with private_sends.hiding(keeper):
            check = _Check(self, flow, sender, keeper)
            try:
                result = await check.verdict(logins[:2])
            except Stopped as stopped:
                result = self._not_tested(stopped.reason, stopped.guardrail)
            result.evidence += await check.take_away()
            keeper.forget()
        return result


class _Check:
    def __init__(self, leg: PasskeyValidator, flow: Flow, sender: Sender, keeper: private_sends.Keeper):
        self.leg, self.flow, self.sender, self.keeper = leg, flow, sender, keeper
        self.people: list[Person] = []
        self.asks_verification = False
        self.used = ""

    async def _ask(self, visitor: Visitor, options: HttpExchange, name: str = "") -> tuple[dict, dict]:
        """(the options object, every plain value of the answer) of one options request."""
        body, doc = options.request_body or None, json_object(options.request_body)
        if name and doc:
            body = json.dumps({k: name if k in _USER_FIELD else v for k, v in doc.items()})
        method = (options.method or "GET").upper()
        out = await visitor.send(method, options.url, headers=plain_headers(options), body=body, counted=method != "GET")
        if why := end_sign(out):
            raise Stopped(why)
        answer = json_object(out.body)
        found = next((d for d in _dicts(answer) if isinstance(d.get("challenge"), str)), None)
        if found is None:
            raise Stopped("an options request gave no challenge")
        self.keeper.keep(found["challenge"])
        return found, {k: v for d in _dicts(answer) for k, v in d.items() if isinstance(v, (str, int))}

    async def _post(self, visitor: Visitor, request: HttpExchange, options: HttpExchange, ours: dict, fresh: dict) -> Any:
        old = {k: v for d in _dicts(json_object(options.response_body)) for k, v in d.items() if isinstance(v, (str, int))}
        body = json.dumps(_filled(json_object(request.request_body), ours, fresh, old))
        out = await visitor.send("POST", request.url, headers=plain_headers(request), body=body)
        if why := end_sign(out):
            raise Stopped(why)
        return out

    async def _join(self, login: OwnedLogin) -> Person:
        """An account signs in and registers a key of ours."""
        person = Person(login, SessionOwner(self.sender, login), Visitor(self.sender, self.keeper))
        await person.visitor.sign_in(login)
        await person.owner.learn(person.visitor.credential(login.url))
        if person.owner.read is None and not person.owner.subject:
            raise Stopped(MISSING)
        found, fresh = await self._ask(person.visitor, self.flow.register_options, self._name(login))
        rp = found.get("rp")
        key = Passkey(str((rp.get("id") if isinstance(rp, dict) else "") or urlsplit(self.flow.origin).hostname), self.flow.origin)
        out = await self._post(person.visitor, self.flow.register, self.flow.register_options, key.register(found["challenge"]), fresh)
        if out.status >= 400:
            raise Stopped("the server did not register the key the test made")
        person.key = key
        self.people.append(person)
        return person

    @staticmethod
    def _name(login: OwnedLogin) -> str:
        return str(login.fields.get(login.user_key) or "")

    async def _login(self, way: str, me: Person, other: Person | None = None) -> Try:
        """One login by passkey in a new session that departs from the right one in `way`."""
        key, visitor = me.key, Visitor(self.sender, self.keeper)
        assert key is not None
        wanted = other if way == FOREIGN and other else me
        found, fresh = await self._ask(visitor, self.flow.login_options, self._name(wanted.login))
        self.asks_verification = self.asks_verification or found.get("userVerification") == "required"
        points: dict[str, dict[str, Any]] = {
            SIGNATURE: {"spoil": True}, ORIGIN: {"origin": f"https://{_ELSEWHERE}"}, RP: {"rp_id": _ELSEWHERE},
            VERIFICATION: {"verified": False}, COUNTER: {"counter": 1},
            FOREIGN: {"credential": other.key.id if other and other.key else b""}}
        challenge = self.used if way == CHALLENGE else found["challenge"]
        out = await self._post(visitor, self.flow.login, self.flow.login_options, key.sign(challenge, **points.get(way, {})), fresh)
        if way == RIGHT:
            self.used = challenge
        visitor.token = {k: v for k, v in (me.login.credential_headers(out.status, out.body, out.headers) or {}).items()
                         if k.lower() != "cookie"}
        self.keeper.keep(*(v.split(" ")[-1] for v in visitor.token.values()))
        credential = visitor.credential(self.flow.login.url)

        async def works() -> bool:
            return bool(credential) and await wanted.owner.same(credential) is True
        return Try(way, await works(), out, works)

    async def verdict(self, logins: list[OwnedLogin]) -> ValidationResult:
        leg, at, key = self.leg, where(self.flow.login), self.sender.case_ref
        self.sender.case_ref = f"{key}:examine"
        me = await self._join(logins[0])
        right = await self._login(RIGHT, me)
        if not right.worked:
            return leg._not_tested("the login with the key the test registered gave no session of the account")
        ways = [SIGNATURE, CHALLENGE, ORIGIN, RP, *([VERIFICATION] if self.asks_verification else [])]
        tries = {way: await self._login(way, me) for way in ways}
        back = await self._login(COUNTER, me)
        note = " OBSERVATION: a signature counter that goes back is accepted." if back.worked else ""
        self.sender.case_ref, other = key, None
        if len(logins) > 1 and not any(one.worked for one in tries.values()):
            other = await self._join(logins[1])
            tries[FOREIGN] = await self._login(FOREIGN, me, other)
        took = [way for way, one in tries.items() if one.worked]
        if not took:
            result = leg._nothing(f"{at} refused each login that departs from the right one ({', '.join(tries)})")
            result.summary += note
            return result
        way = took[0]
        # What a server that takes any signature still has to refuse is a key nobody registered.
        stranger = Person(me.login, me.owner, me.visitor, Passkey(me.key.rp_id, me.key.origin)) if me.key else me
        refused = await self._login(RIGHT, stranger) if way == SIGNATURE else tries[SIGNATURE]
        if refused.worked:
            return leg._lead(f"{at} gives a session for a key nobody registered: it may sign in without any passkey")
        attacks, controls = [tries[way]], [refused]
        for attacking in random_order(SESSIONS - 1):
            one = (await self._login(way, me, other) if attacking else await self._login(RIGHT, stranger) if way == SIGNATURE
                   else await self._login(SIGNATURE, me))
            if one.worked is not attacking:
                return leg._lead(f"{at} took {way} once, not every time")
            (attacks if attacking else controls).append(one)

        def not_in(one: Try) -> Callable[[], Awaitable[bool]]:
            async def ask() -> bool:
                return not await one.check()
            return ask
        if not await reads_follow([a.check for a in attacks], [not_in(c) for c in controls]):
            return leg._lead(f"the sessions {at} gave for {way} did not answer as the account every time")
        cwe = "CWE-294" if way == CHALLENGE else leg.cwe
        more = f" It also took: {'; '.join(took[1:])}." if took[1:] else ""
        control = "a key nobody registered" if way == SIGNATURE else "a wrong signature"
        return leg._result(
            "confirmed", f"Passkey not checked: {at} signs in with {way} ({cwe})", confidence=0.9,
            raw={"cwe": cwe, "took": took, "counter_goes_back": back.worked},
            evidence=f"A key the test made was registered by {me.login.label}. {SESSIONS} logins with {way} each gave the account's "
                     f"session; as many with {control} gave none (8 reads a side, in a random order).{more}{note}"
        ).with_artifacts(baseline=artifact_id_of(right.out), attack=artifact_id_of(attacks[0].out),
                         controls=(artifact_id_of(controls[0].out),))

    async def take_away(self) -> str:
        """Removes the keys the way the application was seen to; names those that stay."""
        shape = next((c for c in captured(self.leg.run_context) if (c.method or "").upper() == "DELETE"
                      and ScopePolicy.origin_of(c.url) == ScopePolicy.origin_of(self.flow.login.url)
                      and any(w in urlsplit(c.url).path.lower() for w in ("passkey", "credential", "webauthn", "authenticator"))), None)
        left = []
        for person in self.people:
            gone = False
            if shape is not None and person.key is not None:
                url = shape.url.split("?")[0].rpartition("/")[0] + "/" + b64(person.key.id)
                try:
                    out = await person.visitor.send("DELETE", url, headers=plain_headers(shape), restore=secrets.token_hex(4))
                    gone = out.status < 300
                except Stopped:
                    gone = False
            if not gone:
                left.append(person.login.label)
        if not self.people:
            return ""
        return f" LEFT IN PLACE: a passkey of {', '.join(left)}, whose key is thrown away." if left else " The keys were removed again."


__all__ = ["Flow", "PasskeyValidator", "flow_of"]
