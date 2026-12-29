"""A captcha that is not checked (validators.session_identity.captcha).

A captured login or create request with a captcha answer is sent again with the captured answer (used once
already), with a made-up one, with an empty one and without the field. Nothing is solved, read or passed
to a solving service.

CWE-804 (Guessable CAPTCHA) is the closest class: a server that takes any answer, or one answer for ever,
can be satisfied by a machine without a guess. CWE-837 would fit the repeated answer alone.

Confirmed when the protected action happens with the made-up or the repeated answer (a login whose session
is the account's, an object that exists) and does not happen without an answer. That control is needed:
an application that asks for a captcha only after failures lets every form through at this moment, which is
a lead at most. The deciding sends are five or six a side, in a secret random order that never strictly
alternates and at spread places among all requests (run_visitor.decide): an application that takes or refuses
each send by chance passes at most about once in 1,000 (creates) or 4,000 (logins), one that does so by turns of
two or three never. The logins and objects they made are then read READ_REPEATS times a side (once in 12,870).
"""
from __future__ import annotations

import re
import secrets
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from harness import private_sends
from harness.models import Finding, HttpExchange
from . import effects as fx
from .base import ValidationResult, artifact_id_of
from .made_objects import Made, Maker, fields_of, makes_objects
from .owned_login import OwnedLogin
from .probe_leg import Stopped
from .run_visitor import (
    FEWEST_DECISIONS, MOST_DECISIONS, IdentityLeg, PlacedSender, Visitor, decide, logins_at, reads_follow, where)
from .session_owner import MISSING, SessionOwner

CAPTCHA_FIELD = re.compile(r"captcha|turnstile", re.I)
_LEFT_OUT, _EMPTY, _MADE_UP, _REPEATED = "no answer", "an empty answer", "a made-up answer", "the captured answer again"


@dataclass
class Done:
    """One send of the protected request."""
    happened: bool
    out: Any
    check: Callable[[], Awaitable[bool]]        # asks again whether its action happened


class _Login:
    def __init__(self, leg: "CaptchaBypassValidator", sender: PlacedSender, keeper: private_sends.Keeper, login: OwnedLogin, field: str):
        self.sender, self.keeper, self.login, self.field = sender, keeper, login, field
        self.owner = SessionOwner(sender, login)

    async def send(self, answer: str | None) -> Done:
        visitor = Visitor(self.sender, self.keeper)
        out = await visitor.sign_in(self.login, {self.field: answer}, captcha_expected=True)
        credential = visitor.credential(self.login.url)
        if credential and self.owner.read is None and not self.owner.subject:
            await self.owner.learn(credential)

        async def works() -> bool:
            return bool(credential) and await self.owner.same(credential) is True
        return Done(await works(), out, works)

    async def end(self) -> str:
        return ""


class _Create:
    def __init__(self, leg: "CaptchaBypassValidator", sender: PlacedSender, keeper: private_sends.Keeper, create: HttpExchange, field: str):
        self.sender = sender
        self.maker, self.field, self.made = Maker(sender, create), field, list[Made]()
        run = sender.run
        principal = run.sessions.identity_principal(create.request_headers)
        self.ref = next((s.session_id for s in run.sessions.identities() if s.principal_id == principal and principal), None)

    async def send(self, answer: str | None) -> Done:
        await self.sender.take_place()
        made = await self.maker.make(self.ref, {self.field: answer})
        if made is not None:
            self.made.append(made)
        out = self.maker.last

        async def exists() -> bool:
            if made is None:
                return False
            seen = await self.maker.read(made.url, self.ref)
            return made.marker in (seen.body or "")
        return Done(await exists(), out, exists)

    async def end(self) -> str:
        for made in self.made:
            await self.maker.remove(made)
        return self.maker.left_text() if self.made else ""


def captcha_field(exchange: HttpExchange) -> str:
    """The captcha field of a captured write, "" without one."""
    if (exchange.method or "").upper() != "POST":
        return ""
    return next((k for k, v in fields_of(exchange)[0].items() if CAPTCHA_FIELD.search(k) and v), "")


class CaptchaBypassValidator(IdentityLeg):
    name = "captcha_bypass"
    finding_class = "captcha_bypass"
    finding_classes = {"captcha_bypass", "captcha bypass", "guessable captcha"}
    cwe = "CWE-804"
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS})
    mechanism_version = "1"
    # A login: four ways to look, and the deciding ones. A create: the way that works and the one without an
    # answer to look, up to one more that made nothing, the deciding ones, and the removal of every object.
    least_writes = max(4 + 2 * MOST_DECISIONS, 3 + 1 + 3 * FEWEST_DECISIONS)

    @classmethod
    def readiness(cls, q):
        from .readiness import Refusal
        if not captcha_field(q.exchange):
            return Refusal("unsupported", "unsupported_boundary", "needs a captured write that carries a captcha answer")
        return cls.writes_refusal(q)

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        field = captcha_field(exchange)
        if not field:
            return self._skip("the captured request carries no captcha answer")
        if held := self._held_back(finding, exchange):
            return held
        login = next((x for x in logins_at(self.run_context, exchange)
                      if urlsplit(x.url).path.rstrip("/") == urlsplit(exchange.url).path.rstrip("/")), None)
        if login is None and not makes_objects(exchange):
            return self._skip("whether the protected action happened can only be read for a declared login or a create request")
        if not self._once(where(exchange)):
            return self._skip(f"{where(exchange)} already has its verdict in this run")
        sender, keeper = self._open(finding, exchange), private_sends.Keeper()
        captured_answer = str(fields_of(exchange)[0][field])
        keeper.keep(captured_answer)
        with private_sends.hiding(keeper):
            action: Any = _Login(self, sender, keeper, login, field) if login else _Create(self, sender, keeper, exchange, field)
            try:
                result = await self._judge(action, exchange, field, captured_answer)
            except Stopped as stopped:
                result = self._not_tested(stopped.reason, stopped.guardrail)
            result.evidence += await action.end()
            keeper.forget()
        return result

    async def _judge(self, action: Any, exchange: HttpExchange, field: str, captured_answer: str) -> ValidationResult:
        def answer(way: str) -> str | None:
            return {_LEFT_OUT: None, _EMPTY: "", _REPEATED: captured_answer}.get(way, f"made-up-{secrets.token_hex(12)}")
        logs_in = isinstance(action, _Login)
        tried: dict[str, Done] = {}
        for way in (_MADE_UP, _REPEATED, _LEFT_OUT, _EMPTY):
            # An object costs its removal too, so a create stops looking when it knows enough.
            if logs_in or way == _LEFT_OUT or not any(done.happened for done in tried.values()):
                tried[way] = await action.send(answer(way))
        took = [way for way, done in tried.items() if done.happened]
        if isinstance(action, _Login) and took and action.owner.read is None and not action.owner.subject:
            return self._not_tested(MISSING)
        at = where(exchange)
        if not took:
            return self._nothing(f"{at} did nothing without a new captcha answer")
        if _LEFT_OUT in took:
            return self._lead(f"{at} works without any captcha answer at this moment; it may be asked for only after failures, or "
                              "never", "Fail the login a few times on an own account, then send it without an answer.")
        way = next((w for w in (_MADE_UP, _REPEATED) if w in took), "")
        if not way:
            return self._lead(f"{at} takes an empty captcha answer, though not a missing one")
        attacks: list[Done] = []
        controls: list[Done] = []

        async def send(which: str, into: list[Done]) -> bool:
            into.append(await action.send(answer(which)))
            return into[-1].happened
        repeats = MOST_DECISIONS if logs_in else FEWEST_DECISIONS
        wrong = await decide(action.sender, lambda: send(way, attacks), lambda: send(_LEFT_OUT, controls), repeats)
        if wrong:
            return self._lead(f"{at} worked with {way}, but not every time" if wrong == "attack" else
                              f"{at} worked without any answer as well when it was repeated")

        def refused(done: Done) -> Callable[[], Awaitable[bool]]:
            async def ask() -> bool:
                return not await done.check()
            return ask
        if not await reads_follow([d.check for d in attacks], [refused(d) for d in controls]):
            return self._lead(f"what {at} did with {way} was not there in every read")
        what = "the login gave the account's session" if isinstance(action, _Login) else "the object exists"
        control = controls[0].out
        return self._result(
            "confirmed", f"Captcha not checked: {at} works with {way} ({self.cwe})", confidence=0.9,
            raw={"field": field, "took": took},
            evidence=f"{at} was sent {repeats} times with {way} in {field!r}, and each time {what}. Sent as often without the field, "
                     "it did nothing. 8 reads a side, in a random order, agreed."
        ).with_artifacts(baseline=artifact_id_of(attacks[-1].out), attack=artifact_id_of(attacks[0].out),
                         controls=(artifact_id_of(control),))


__all__ = ["CaptchaBypassValidator", "captcha_field"]
