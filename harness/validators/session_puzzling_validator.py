"""Session puzzling (validators.session_identity.puzzling; WSTG-SESS-08).

The first step of a reset, a registration or a wizard stores a name in the visitor's session. When a page
of the account reads the same variable, that step is a login without a password. A new session sends the
captured step with the name of an account the run owns, and then reads a page of that account.

CWE-841 (Improper Enforcement of Behavioral Workflow): each page is right alone; what is missing is the
check that the steps between them, the login among them, were done. CWE-287 names the effect, not the cause.

Confirmed when that session is shown what the account's own login is shown (session_owner.py) while two
controls are not: a new session without the step, and one whose step named nobody. The second one tells a
page that repeats the typed name from the account's page: with both names cut out they look the same.
MOST_DECISIONS new sessions a side send the step, with the account's name and with nobody's, in a secret random order that
never strictly alternates and at spread places among all requests (run_visitor.decide): an application that signs
a session in by chance, whatever name the step holds, passes at most once in 4,096, and one that does so by turns of
two or three never. Those sessions are then read READ_REPEATS times a side: by chance or by turns once in 12,870.
"""
from __future__ import annotations

import json
import re
import secrets
from dataclasses import dataclass
from functools import partial
from urllib.parse import urlencode, urlsplit

from harness import private_sends
from harness.access_shown import refusal
from harness.models import Finding, HttpExchange
from harness.run_context_scope import ScopePolicy
from harness.security import is_identity_credential_header
from . import effects as fx
from .base import ValidationResult, artifact_id_of
from .oauth_walk import forms_of
from .owned_login import OwnedLogin, _fields
from .probe_inputs import captured
from .probe_leg import Stopped
from .run_visitor import (
    MOST_DECISIONS, IdentityLeg, PlacedSender, Visitor, decide, end_sign, logins_at, plain_headers, reads_follow, where)
from .session_owner import MISSING, SessionOwner, _Read, _view

_FIRST_STEP = re.compile(r"forgot|reset|recover|lost|regist|sign[-_]?up|join|enrol|step|wizard|begin|start|check", re.I)
_SIGNS_IN_OR_OUT = re.compile(r"(?:log|sign)[-_]?(?:in|out|on|off)(?:\b|_)", re.I)
_SECRET_FIELD = re.compile(r"pass|pwd|secret|otp|pin", re.I)
_TOKEN_FIELD = re.compile(r"csrf|xsrf|authenticity|_token|nonce", re.I)


@dataclass
class Step:
    """A captured request without a password that names an account of the run."""
    exchange: HttpExchange
    login: OwnedLogin
    fields: dict
    kind: str
    key: str                # the field that holds the name

    def body(self, name: str, fresh: dict) -> str:
        fields = {**self.fields, **fresh, self.key: name}
        return json.dumps(fields) if self.kind == "json" else urlencode(fields)

    def nobody(self) -> str:
        name = str(self.fields[self.key])
        made_up = f"nobody-{secrets.token_hex(5)}"
        return f"{made_up}@example.invalid" if "@" in name else made_up


def first_step(exchange: HttpExchange, logins: list[OwnedLogin]) -> Step | None:
    """The step this capture is, when it names one of the run's accounts and signs nobody in."""
    path = urlsplit(exchange.url).path
    if (exchange.method or "").upper() != "POST" or not _FIRST_STEP.search(path) or _SIGNS_IN_OR_OUT.search(path):
        return None
    if any(k.lower() == "authorization" for k in exchange.request_headers or {}):
        return None
    kind = next((v for k, v in (exchange.request_headers or {}).items() if k.lower() == "content-type"), "")
    fields, how = _fields(exchange.request_body, kind)
    if any(_SECRET_FIELD.search(k) for k in fields):
        return None
    for login in logins:
        name = str(login.fields.get(login.user_key) or "")
        key = next((k for k, v in fields.items() if name and str(v).lower() == name.lower()), "")
        if key and ScopePolicy.origin_of(login.url) == ScopePolicy.origin_of(exchange.url):
            return Step(exchange, login, fields, how, key)
    return None


class SessionPuzzlingValidator(IdentityLeg):
    name = "session_puzzling"
    finding_class = "session_puzzling"
    finding_classes = {"session_puzzling", "session puzzling", "session variable overloading"}
    cwe = "CWE-841"
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS})
    mechanism_version = "1"
    # The account's own login, one step of each kind to look, and the deciding ones.
    least_writes = 1 + 2 + 2 * MOST_DECISIONS

    @classmethod
    def readiness(cls, q):
        from .readiness import Refusal
        if first_step(q.exchange, logins_at(q.run_context, q.exchange)) is None:
            return Refusal("unsupported", "unsupported_boundary",
                           "needs a captured first step (reset, registration, wizard) that names an account of the run")
        return cls.writes_refusal(q)

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        if held := self._held_back(finding, exchange):
            return held
        step = first_step(exchange, logins_at(self.run_context, exchange))
        if step is None:
            return self._skip("the capture is no first step that names an account of the run with a declared login")
        if not self._once(where(exchange)):
            return self._skip(f"{where(exchange)} already has its verdict in this run")
        sender, keeper = self._open(finding, exchange), private_sends.Keeper()
        with private_sends.hiding(keeper):
            try:
                return await _Walk(self, sender, keeper, step).verdict()
            except Stopped as stopped:
                return self._not_tested(stopped.reason, stopped.guardrail)
            finally:
                keeper.forget()


class _Walk:
    def __init__(self, leg: SessionPuzzlingValidator, sender: PlacedSender, keeper: private_sends.Keeper, step: Step):
        self.leg, self.sender, self.keeper, self.step = leg, sender, keeper, step
        self.owner = SessionOwner(sender, step.login)
        self.names: tuple[str, ...] = ()

    async def _new(self, name: str = "") -> Visitor:
        """A new session, which has sent the step with `name` (or nothing at all)."""
        visitor, exchange = Visitor(self.sender, self.keeper), self.step.exchange
        page = await visitor.send("GET", exchange.url, headers=_as_page(exchange), counted=False)
        if not name:
            return visitor
        fresh = {n: v for form in forms_of(page.body or "") for n, v, _, _ in form.fields
                 if _TOKEN_FIELD.search(n) and n in self.step.fields}
        await self.sender.take_place()
        out = await visitor.send("POST", exchange.url, headers=plain_headers(exchange), body=self.step.body(name, fresh))
        if why := end_sign(out):
            raise Stopped(why)
        return visitor

    def _pages(self) -> list[_Read]:
        """The account's pages whose answer is to be compared, the one session_owner chose first."""
        pages = [self.owner.read] if self.owner.read else []
        origin = ScopePolicy.origin_of(self.step.exchange.url)
        for c in captured(self.leg.run_context):
            if (c.method or "GET").upper() == "GET" and ScopePolicy.origin_of(c.url) == origin and c.response_status == 200 \
                    and any(is_identity_credential_header(k) for k in c.request_headers or {}) \
                    and c.url not in [p.url for p in pages]:
                pages.append(_Read(c.url, plain_headers(c)))
        return pages[:3]

    def _shown(self, body: str) -> str:
        """An answer without the names that were typed."""
        view = _view(body)
        for name in sorted(self.names, key=len, reverse=True):
            view = re.sub(re.escape(name), "(name)", view, flags=re.I)
        return view

    async def _same(self, visitor: Visitor, page: _Read, right: str) -> bool:
        out = await visitor.send("GET", page.url, headers=page.headers, counted=False, private=False)
        self.last = out
        return not refusal(out.status, out.body or "") and self._shown(out.body or "") == right

    async def verdict(self) -> ValidationResult:
        leg, step = self.leg, self.step
        name, nobody = str(step.login.fields[step.login.user_key]), step.nobody()
        self.names = (name, nobody)
        signed_in = Visitor(self.sender, self.keeper)
        baseline = await signed_in.sign_in(step.login)
        credential = signed_in.credential(step.login.url)
        if not credential:
            return leg._not_tested("the declared login of the account gave no session")
        await self.owner.learn(credential)
        if self.owner.read is None and not self.owner.subject:
            return leg._not_tested(MISSING)
        named, other, plain = await self._new(name), await self._new(nobody), await self._new()
        for page in self._pages():
            read = await signed_in.send("GET", page.url, headers=page.headers, counted=False, private=False)
            right = self._shown(read.body or "")
            if refusal(read.status, read.body or "") or await self._same(plain, page, right):
                continue        # a page anybody is shown says nothing
            if not await self._same(named, page, right):
                continue
            attack = self.last
            if await self._same(other, page, right):
                return leg._lead(f"{urlsplit(page.url).path} shows whatever name the step typed, and nothing else of the account")
            control = self.last
            attacks: list[Visitor] = []
            others: list[Visitor] = []

            async def step_with(who: str, into: list[Visitor], page=page, right=right) -> bool:
                into.append(await self._new(who))
                return await self._same(into[-1], page, right)
            wrong = await decide(self.sender, partial(step_with, name, attacks), partial(step_with, nobody, others), MOST_DECISIONS)
            if wrong:
                return leg._lead("a session that sent the step was shown the account's page, but not every time" if wrong == "attack"
                                 else "a session whose step named nobody was shown the account's page as well")
            controls = [*others, plain, await self._new()]

            def one(visitor: Visitor, wanted: bool, page=page, right=right):
                async def ask() -> bool:
                    return await self._same(visitor, page, right) is wanted
                return ask
            if not await reads_follow([one(v, True) for v in attacks], [one(v, False) for v in controls]):
                return leg._lead("a session that sent the step was shown the account's page once, not every time")
            path = urlsplit(page.url).path
            return leg._result(
                "confirmed", f"Session puzzling: after {where(step.exchange)} with an account's name, a session that never "
                f"logged in is shown that account's {path} ({leg.cwe})", confidence=0.9,
                raw={"step": where(step.exchange), "page": path, "field": step.key, "requests": self.sender.sent + self.sender.reads},
                evidence=(f"{MOST_DECISIONS} new sessions sent {where(step.exchange)} with the name of {step.login.label} in {step.key!r} and "
                          f"no password; GET {path} then answered as after that account's login, each of 8 times. Sessions without "
                          f"the step, and sessions whose step named nobody, never got that answer (8 reads, in a random order).")
            ).with_artifacts(baseline=artifact_id_of(baseline), attack=artifact_id_of(attack), controls=(artifact_id_of(control),))
        return leg._nothing(f"after {where(step.exchange)} no page of the account opened to a session without a login")


def _as_page(exchange: HttpExchange) -> dict[str, str]:
    return {k: v for k, v in plain_headers(exchange).items() if k.lower() not in ("content-type", "origin")}


__all__ = ["SessionPuzzlingValidator", "Step", "first_step"]
