"""What the checks of validators.session_identity share: a visitor of the run with cookies of its own,
the gates in front of a check that writes, and the closing reads.

A visitor starts with nothing. Its cookies live in memory; the answer of a write is withheld from
evidence, and every value a check names is cut out of what is written down (private_sends). A sign
of a lockout, a "too many requests", a captcha or a second factor that nobody declared ends the check.
"""
from __future__ import annotations

import secrets
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import httpx

from harness import guardrails, private_sends
from harness.models import Finding, HttpExchange
from harness.run_context_requests import TypedRequest
from harness.run_context_scope import ScopePolicy
from harness.security import is_credential_header
from .base import ValidationResult
from .oauth_walk import _CAPTCHA, _LOCKED, _SECOND_FACTOR, Note
from .owned_login import OwnedLogin, owned_logins
from .probe_leg import ProbeLeg, Sender, Stopped
from .random_order import READ_REPEATS, follows, random_order, shuffled

SECTION = "session_identity"
# Sessions a side in a closing proof. Each costs a write or two; the reads that judge them do not.
SESSIONS = 3
# Deciding writes a side, where the application may let one through by chance: by luck once in 1,024 at five a side.
FEWEST_DECISIONS, MOST_DECISIONS = 5, 6
_NOT_REPLAYED = frozenset({"host", "content-length", "connection", "accept-encoding"})


@dataclass(frozen=True)
class Settings:
    """The numbers of validators.session_identity."""
    max_requests: int = 60
    max_candidates: int = 50

    @classmethod
    def of(cls, section: Any) -> "Settings":
        def number(name: str, most: int) -> int:
            value = getattr(section, name, None)
            value = getattr(cls, name) if not isinstance(value, int) or isinstance(value, bool) else value
            return max(1, min(value, most))
        return cls(number("max_requests", 200), number("max_candidates", 50))


def plain_headers(exchange: HttpExchange) -> dict[str, str]:
    """The captured headers without anybody's credentials."""
    return {k: v for k, v in (exchange.request_headers or {}).items()
            if not is_credential_header(k) and k.lower() not in _NOT_REPLAYED}


def end_sign(out: Any, *, captcha_expected: bool = False) -> str:
    """Why nothing more may be sent for this account, read from one answer; "" when nothing says so."""
    text = (out.body or "")[:100_000]
    if out.status in (423, 429) or _LOCKED.search(text):
        return "the application shows a sign of a lockout or a limit"
    if not captcha_expected and out.status is not None and out.status >= 400 and _CAPTCHA.search(text):
        return "the application asks for a captcha"
    if any(k.lower() == "retry-after" for k in out.headers or {}):
        return "the application asks to wait"
    return ""


class PlacedSender(Sender):
    """probe_leg's sender, which can put a deciding request at a chosen place among all requests."""
    place: int | None = None

    async def take_place(self) -> None:
        """Harmless reads of the start page until the next request stands at `place` (mod 6)."""
        while self.place is not None and (self.sent + self.reads) % 6 != self.place:
            await self.request(TypedRequest("GET", ScopePolicy.origin_of(self.exchange.url) + "/", answer_note=Note()), counted=False)
        self.place = None


def fair_order(repeats: int) -> list[bool]:
    """A secret random order of attacks and controls that never alternates strictly: a server that lets
    every second write through cannot fit it."""
    while True:
        order = random_order(repeats)
        if any(a == b for a, b in zip(order, order[1:])):
            return order


async def decide(sender: PlacedSender, attack: Callable[[], Awaitable[bool]], control: Callable[[], Awaitable[bool]],
                 repeats: int) -> str:
    """The deciding writes, `repeats` a side: "" when every attack worked and no control did, else the side
    that did not fit. Each says whether it worked, and calls `sender.take_place()` right before its write. The
    writes of a side stand at different places (mod 6) among all requests, so that servers which take turns
    by two or three requests cannot give one side one server."""
    places = {True: shuffled(6), False: shuffled(6)}
    for attacking in fair_order(repeats):
        sender.place = places[attacking].pop()
        worked = await (attack if attacking else control)()
        sender.place = None
        if worked is not attacking:
            return "attack" if attacking else "control"
    return ""


class Visitor:
    """One browser of the run, signed in as nobody."""

    def __init__(self, sender: PlacedSender, keeper: private_sends.Keeper):
        self.sender, self.keeper = sender, keeper
        self.jar = httpx.Cookies()
        self.token: dict[str, str] = {}         # a header a declared login handed out

    def credential(self, url: str) -> dict[str, str]:
        probe = httpx.Request("GET", url)
        self.jar.set_cookie_header(probe)
        cookie = probe.headers.get("cookie", "")
        return {**self.token, **({"Cookie": cookie} if cookie else {})}

    async def send(self, method: str, url: str, *, headers: dict[str, str] | None = None, body: str | None = None,
                   counted: bool = True, restore: str = "", private: bool = True) -> Any:
        """`private`: evidence keeps the kind of the answer, not its text."""
        sessions, credential, ref = self.sender.run.sessions, self.credential(url), None
        if credential:
            ref = f"{self.sender.leg}-{secrets.token_hex(6)}"
            sessions.register(ref, ref, headers=credential, allowed_origins=[url], ephemeral=True)
        try:
            out = await self.sender.request(
                TypedRequest(method, url, headers=dict(headers or {}), body=body, restore_ref=restore,
                             answer_note=Note() if private else None), ref, counted=counted)
        finally:
            if ref:
                await sessions.unregister(ref)
        self.jar.extract_cookies(out.to_httpx_response(method, url))
        self.keeper.keep(*(c.value for c in self.jar.jar))
        return out

    async def sign_in(self, login: OwnedLogin, fields: dict | None = None, *, captcha_expected: bool = False) -> Any:
        """The declared login, with `fields` changed (None leaves a field out). Whether it worked is for
        SessionOwner to say; a sign that ends the check does so here."""
        changed = OwnedLogin(**{**login.__dict__, "fields": {
            k: v for k, v in {**login.fields, **(fields or {})}.items() if v is not None}})
        self.keeper.keep(login.password)
        request = changed.request()
        await self.sender.take_place()
        out = await self.send(request.method, request.url, headers=dict(request.headers), body=request.body)
        if why := end_sign(out, captcha_expected=captcha_expected):
            raise Stopped(why)
        self.token = {k: v for k, v in (login.credential_headers(out.status, out.body, out.headers) or {}).items()
                      if k.lower() != "cookie"}
        self.keeper.keep(*(v.split(" ")[-1] for v in self.token.values()))
        if not self.token and out.status and out.status < 400 and _SECOND_FACTOR.search((out.body or "")[:5000]):
            raise Stopped("the login asks for a second factor nobody declared")
        return out


async def reads_follow(attacks: Sequence[Callable[[], Awaitable[bool | None]]],
                       controls: Sequence[Callable[[], Awaitable[bool | None]]]) -> bool:
    """The closing proof: READ_REPEATS reads a side in a secret random order, spread over the sessions
    of that side. An application that does not look at the session passes at most once in 12,870."""
    first = iter(attacks[i % len(attacks)] for i in shuffled(READ_REPEATS))
    second = iter(controls[i % len(controls)] for i in shuffled(READ_REPEATS))
    return await follows(lambda: next(first)(), lambda: next(second)()) is True


class IdentityLeg(ProbeLeg):
    """A check that writes, with accounts the run owns only."""
    takes_ownership = False
    least_writes = 1

    def __init__(self, *, allowed_hosts: Any = None, run_context: Any = None, ownership: Any = None,
                 settings: Settings | None = None):
        super().__init__(allowed_hosts=allowed_hosts, run_context=run_context, ownership=ownership)
        self.settings = settings or Settings()

    @classmethod
    def writes_refusal(cls, q: Any) -> Any:
        """The readiness of a check whose every case is a write."""
        from .readiness import Refusal
        config = q.gate_config
        if config is None or not config.allow_mutating_replay or cls.name not in (config.mutating_ceiling_by_check or {}) \
                or q.run_context.gate.mutating_headroom(None, cls.name)[2] < cls.least_writes:
            return Refusal("policy_denied", "mutating_policy_denied",
                           f"it writes: needs allow_mutating_replay and mutating_ceiling_by_check.{cls.name} >= {cls.least_writes}")
        q.mechanism = f"{cls.name}.{cls.finding_class}"
        return None

    def _held_back(self, finding: Finding, exchange: HttpExchange) -> ValidationResult | None:
        held = super()._held_back(finding, exchange)
        if held is not None:
            return held
        gate = self.run_context.gate.config
        listed = self.name in (gate.mutating_ceiling_by_check or {})
        room = self.run_context.gate.mutating_headroom(finding.finding_id or None, self.name)[0]
        if gate.allow_mutating_replay and listed and room >= self.least_writes:
            return None
        why = (f"it writes: needs validators.allow_mutating_replay and room for {self.least_writes} writes in "
               f"validators.mutating_ceiling_by_check.{self.name}")
        code = "mutating_replay_off" if not gate.allow_mutating_replay else "ceiling_too_low" if listed else "ceiling_missing"
        return self._skip(why, guardrails.make(code, check=self.name, required=self.least_writes, reason=why))

    def _once(self, key: Any) -> bool:
        """Whether this is the first time the run asks about `key`."""
        asked: set = self.run_context.probed_inputs.setdefault(self.name, set())
        new = key not in asked
        asked.add(key)
        return new

    def _open(self, finding: Finding, exchange: HttpExchange) -> PlacedSender:
        return PlacedSender(self.run_context, self.name, exchange, finding.finding_id or f"{self.name}-{secrets.token_hex(6)}",
                      self.settings.max_requests)

    def _not_tested(self, why: str, guardrail: Any = None) -> ValidationResult:
        from harness.control_outcome import CONTROL_NOT_RUN
        return self._result("inconclusive", f"Not tested: {why}", limitation=why, control_outcome=CONTROL_NOT_RUN,
                            guardrail=guardrail.to_dict() if guardrail else None)

    def _lead(self, why: str, by_hand: str = "Repeat the named steps by hand.") -> ValidationResult:
        return self._result("not_confirmed", f"Lead, not confirmed: {why}", raw={"lead": True}, limitation=why,
                            manual_verification=by_hand)

    def _nothing(self, why: str) -> ValidationResult:
        return self._result("not_confirmed", f"Nothing observed: {why}")


def logins_at(run: Any, exchange: HttpExchange) -> list[OwnedLogin]:
    """The run's declared logins at this application."""
    origin = ScopePolicy.origin_of(exchange.url)
    return [login for login in owned_logins(run)
            if ScopePolicy.origin_of(login.url) == origin and run.scope.in_scope(login.url)]


def where(exchange: HttpExchange) -> str:
    return f"{(exchange.method or 'GET').upper()} {urlsplit(exchange.url).path or '/'}"


__all__ = ["FEWEST_DECISIONS", "MOST_DECISIONS", "SECTION", "SESSIONS", "IdentityLeg", "PlacedSender", "Settings", "Visitor", "end_sign", "decide",
           "fair_order", "logins_at", "plain_headers", "reads_follow", "where"]
