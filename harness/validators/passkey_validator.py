"""Passkeys that are not checked (validators.session_identity.passkeys; WebAuthn level 2, 7.2; from memory).

A key the test makes itself (passkey_key.py) is registered by an account of the run through the captured
flow. Its logins then depart from the right one in one point each: a wrong signature, a challenge that was
used before, another origin, another RP ID, no user verification where the server asked for it, and the
credential id of a second account of the run. A signature counter that goes back is an observation: the
specification leaves the answer to the server, and a counter that is always zero is allowed.

CWE-287 (Improper Authentication); the used challenge is CWE-294 (Authentication Bypass by Capture-replay).
Without a captured registration and login by passkey nothing is sent.

The worst case has a way of its own: the account's name with a key nobody registered, where the same with a
made-up name gives no session. That needs an options request that carries a name; without one it is a lead.

Confirmed when such a login gives the session of the account (session_owner.py) each time and its control (the
same with a wrong signature) never, three to six times a side as the write ceiling allows, in a secret random
order that never strictly alternates and at spread places among all requests (run_visitor.decide). The result
says how often. At three a side a server that takes a wrong login now and then can be confirmed too, and is
broken all the same. The sessions are then read READ_REPEATS times a side (by chance once in 12,870).
"""
from __future__ import annotations

import json
import secrets
from collections.abc import Awaitable, Callable, Iterator
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from harness import private_sends
from harness.access_shown import refusal
from harness.models import Finding, HttpExchange
from harness.run_context_scope import ScopePolicy
from . import effects as fx
from .base import ValidationResult, artifact_id_of
from .owned_login import OwnedLogin
from .passkey_key import Passkey, b64, unb64
from .probe_inputs import captured, json_object
from .probe_leg import Stopped
from .run_visitor import (
    MOST_DECISIONS, IdentityLeg, PlacedSender, Visitor, decide, end_sign, logins_at, plain_headers, reads_follow, where)
from .session_owner import MISSING, SessionOwner, subject

_ELSEWHERE = "elsewhere.invalid"
_OURS = frozenset({"id", "rawId", "clientDataJSON", "attestationObject", "authenticatorData", "signature"})
USER_FIELDS = ("username", "user", "email", "login", "userName")
SIGNATURE, CHALLENGE, ORIGIN, RP, VERIFICATION, FOREIGN, COUNTER, RIGHT, UNKNOWN, NOBODY = (
    "a wrong signature", "a challenge that was used before", "another origin", "another RP ID",
    "no user verification, which the server asked for", "the credential id of another account", "a counter that goes back", "the right one",
    "the name of the account and a key nobody registered", "a made-up name and a key nobody registered")
LEAST_PASSKEY = 3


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
    # The examination: one account signs in and registers (3), eight logins of 2 requests. The proof, counted on
    # its own as oauth_flow's is, has the ceiling's room: the second account's 5, the deciding logins, 2 removals.
    least_writes = 3 + 2 * 8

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
    def __init__(self, leg: PasskeyValidator, flow: Flow, sender: PlacedSender, keeper: private_sends.Keeper):
        self.leg, self.flow, self.sender, self.keeper = leg, flow, sender, keeper
        self.people: list[Person] = []
        self.asks_verification = False
        self.used = ""

    async def _ask(self, visitor: Visitor, options: HttpExchange, name: str = "") -> tuple[dict, dict]:
        """(the options object, every plain value of the answer) of one options request."""
        body, doc = options.request_body or None, json_object(options.request_body)
        if name and doc:
            body = json.dumps({k: name if k in USER_FIELDS else v for k, v in doc.items()})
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

    def _carries_name(self) -> bool:
        """Whether the options request of a login says who wants to sign in."""
        return any(k in USER_FIELDS for k in json_object(self.flow.login_options.request_body) or {})

    async def _any_session(self, owner: SessionOwner, credential: dict[str, str]) -> bool:
        """Whether this credential opens the account page for anybody at all."""
        if owner.read is None:
            return bool(subject(credential))
        out = await owner._ask(owner.read, credential)
        return not refusal(out.status, out.body or "")

    async def _login(self, way: str, me: Person, other: Person | None = None) -> Try:
        """One login by passkey in a new session that departs from the right one in `way`."""
        key, visitor = me.key, Visitor(self.sender, self.keeper)
        assert key is not None
        wanted = other if way == FOREIGN and other else me
        if way in (UNKNOWN, NOBODY):
            key = Passkey(key.rp_id, key.origin)
        name = f"nobody-{secrets.token_hex(5)}" if way == NOBODY else self._name(wanted.login)
        if "@" in self._name(wanted.login) and way == NOBODY:
            name += "@example.invalid"
        found, fresh = await self._ask(visitor, self.flow.login_options, name)
        self.asks_verification = self.asks_verification or found.get("userVerification") == "required"
        points: dict[str, dict[str, Any]] = {
            SIGNATURE: {"spoil": True}, ORIGIN: {"origin": f"https://{_ELSEWHERE}"}, RP: {"rp_id": _ELSEWHERE},
            VERIFICATION: {"verified": False}, COUNTER: {"counter": 1},
            FOREIGN: {"credential": other.key.id if other and other.key else b""}}
        challenge = self.used if way == CHALLENGE else found["challenge"]
        await self.sender.take_place()
        out = await self._post(visitor, self.flow.login, self.flow.login_options, key.sign(challenge, **points.get(way, {})), fresh)
        if way == RIGHT:
            self.used = challenge
        visitor.token = {k: v for k, v in (me.login.credential_headers(out.status, out.body, out.headers) or {}).items()
                         if k.lower() != "cookie"}
        self.keeper.keep(*(v.split(" ")[-1] for v in visitor.token.values()))
        credential = visitor.credential(self.flow.login.url)

        async def works() -> bool:
            if way == NOBODY:           # whoever it is: nobody has that name
                return bool(credential) and await self._any_session(wanted.owner, credential)
            return bool(credential) and await wanted.owner.same(credential) is True
        return Try(way, await works(), out, works)

    async def verdict(self, logins: list[OwnedLogin]) -> ValidationResult:
        leg, at, key = self.leg, where(self.flow.login), self.sender.case_ref
        self.sender.case_ref = f"{key}:examine"
        me = await self._join(logins[0])
        right = await self._login(RIGHT, me)
        if not right.worked:
            return leg._not_tested("the login with the key the test registered gave no session of the account")
        ways = [UNKNOWN, SIGNATURE, CHALLENGE, ORIGIN, RP, *([VERIFICATION] if self.asks_verification else [])]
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
        if way == UNKNOWN and not self._carries_name():
            return leg._lead(f"{at} gives a session for a key nobody registered; the options request carries no name, so it cannot "
                             "be told whose session it hands out, or whether it signs in without any passkey")
        control = NOBODY if way == UNKNOWN else UNKNOWN if way == SIGNATURE else SIGNATURE
        attacks: list[Try] = []
        controls: list[Try] = []

        async def send(which: str, into: list[Try]) -> bool:
            into.append(await self._login(which, me, other))
            return into[-1].worked
        room = leg.run_context.gate.mutating_headroom(key, leg.name)[0] - len(self.people)      # each key is removed again
        repeats = min(MOST_DECISIONS, room // 4)
        if repeats < LEAST_PASSKEY:
            return leg._lead(f"{at} took {way} once; the write ceiling leaves no room to repeat it")
        if wrong := await decide(self.sender, lambda: send(way, attacks), lambda: send(control, controls), repeats):
            return leg._lead(f"{at} took {way}, but not every time" if wrong == "attack" else f"{at} gives a session for {control} as well")

        def not_in(one: Try) -> Callable[[], Awaitable[bool]]:
            async def ask() -> bool:
                return not await one.check()
            return ask
        if not await reads_follow([a.check for a in attacks], [not_in(c) for c in controls]):
            return leg._lead(f"the sessions {at} gave for {way} did not answer as the account every time")
        cwe = "CWE-294" if way == CHALLENGE else leg.cwe
        more = f" It also took: {'; '.join(took[1:])}." if took[1:] else ""
        return leg._result(
            "confirmed", f"Passkey not checked: {at} signs in with {way} ({cwe})", confidence=0.9,
            raw={"cwe": cwe, "repeats": repeats, "took": took, "counter_goes_back": back.worked},
            evidence=f"A key the test made was registered by {me.login.label}. Logins with {way} gave the "
                     f"account's session {repeats} of {repeats} times, logins with {control} 0 of {repeats} (then 8 reads a side, in a random order).{more}{note}"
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
