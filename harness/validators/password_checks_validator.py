"""Default and guessable passwords (validators.password_checks; WSTG-ATHN-02), off by default.

Only accounts in engagement_terms.password_accounts, at most password_tries.MOST_TRIES tries for each, for good
(harness/password_tries.py). A try is counted before it is sent. Accounts seen elsewhere are suggested for
the list and never tried.

One account: a random password, at most two candidates, and when one signs in, random ones again and that
candidate once more, in an order that servers taking turns by two or three logins do not fit (`_repeat`); each
try stands at the same place (mod 6) among all requests, so that turns by request give all of them one server. "Signs in" is never a status: a page of the application names the account to this
session, and names it neither to a visitor, nor to the run's own accounts, nor to the session a wrong try left.

The first sign of a lockout ends the account for the engagement, a second account's ends the login page:
a stop word, 423, 429, a wait, a captcha, a second factor, a slower answer, a mail about it, or any wrong
answer that is unlike the first wrong one. At the end the run's own login is used once, so that a lockout by
address is seen.

CWE-1392 (Use of Default Credentials), CWE-521 (Weak Password Requirements).

Confirmed: at least two random passwords refused, the candidate twice accepted, and 8 closing reads a side in a
secret random order. A page that names the account by luck passes those once in 12,870 at most. A login that
lets any password in now and then passes five tries up to once in 10: that is broken authentication too, and
the evidence says that it would look the same. With no repeat that fits, or one control only: a lead.
"""
from __future__ import annotations

import asyncio
import contextlib
import re
import secrets
import sqlite3
import time
from collections.abc import Awaitable, Callable, Iterator
from dataclasses import dataclass, field, replace
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlsplit

from harness import engagement_terms, password_tries, private_sends
from harness.access_shown import refusal
from harness.mail_sink import mailroom
from harness.models import Finding, HttpExchange
from harness.password_tries import MOST_TRIES, CountLost, account_name
from harness.path_keys import is_self_read
from harness.run_context_scope import ScopePolicy
from harness.security import is_identity_credential_header
from . import effects as fx
from .auth_sequence_support import _LOGOUT_PATH, _logout_requests
from .base import ValidationResult, artifact_id_of
from .oauth_walk import _CAPTCHA, _SECOND_FACTOR
from .owned_login import _PASS_KEYS, _USER_KEYS, OwnedLogin, _fields, _key, owned_login_for
from .password_candidates import Candidate, candidates, read_file, recognised
from .probe_inputs import captured
from .probe_leg import Stopped
from .run_visitor import IdentityLeg, PlacedSender, Visitor, end_sign, plain_headers, reads_follow
from .session_owner import SessionOwner, _Read, _view

# Random, candidate, random, candidate again: with fewer tries left nothing can be shown.
FEWEST_TRIES = 4
MOST_CANDIDATES = 2
MOST_PAGES = 4
_LIMIT_TEXT = re.compile(r"(?:attempt|tr(?:y|ies))s?\s+(?:left|remain)|remaining\s+(?:attempt|tr)|temporar\w+ (?:block|disabl|unavail)", re.I)
_LOCK_MAIL = re.compile(r"lock|block|suspend|disabled|too many|failed|unusual|suspicious|attempt", re.I)
_ONE_TIME = re.compile(r"csrf|xsrf|authenticity|_token|nonce|captcha|turnstile|otp|totp", re.I)
_sleep: Callable[[float], Awaitable[None]] = asyncio.sleep


@dataclass(frozen=True)
class PasswordSettings:
    """validators.password_checks. Each limit can only be lowered from the owner's."""
    max_tries_per_account: int = MOST_TRIES
    max_tries_per_login: int = 10
    pause_seconds: float = 5.0
    password_file: str = field(default="", repr=False)
    company: str = ""

    @classmethod
    def of(cls, section: Any) -> "PasswordSettings":
        def number(name: str, least: float, most: float) -> float:
            value = getattr(section, name, None)
            if not isinstance(value, (int, float)) or isinstance(value, bool):
                value = getattr(cls, name)
            return max(least, min(value, most))
        return cls(int(number("max_tries_per_account", 0, MOST_TRIES)), int(number("max_tries_per_login", 0, 100)),
                   float(number("pause_seconds", 0, 3600)), str(getattr(section, "password_file", None) or ""),
                   str(getattr(section, "company", None) or ""))


class _Undecided(Exception):
    """The account's tries end here without a verdict."""


class _LockoutSign(_Undecided):
    """A sign of a lockout, or an answer nobody can explain: stored, nothing more is sent for the account."""


@dataclass
class _Try:
    visitor: Visitor
    out: Any
    worked: bool
    seconds: float
    view: tuple


@dataclass
class _Account:
    names: tuple[str, ...]              # the first is the one that signs in
    lead: str = ""                      # why it works and is no proof
    seen: tuple = ()                    # first refused, last accepted, the refused ones: artifacts
    verdict: str = "not tested"         # works | refused | undecided | not tested
    reason: str = ""
    candidate: Candidate | None = None
    tries: int = 0
    notes: list[str] = field(default_factory=list)

    @property
    def name(self) -> str:
        return self.names[0]

    def line(self) -> str:
        return f"account {self.name!r}: {self.verdict}" + (f" ({'; '.join([self.reason, *self.notes])})" if self.reason or self.notes else "")


class _NamedTo(SessionOwner):
    """Whether a page names the listed account to a session."""

    async def find(self) -> bool:
        """A page that names it neither to a visitor nor to an account of the run. Before the first try."""
        for read in list(self._reads())[:MOST_PAGES]:
            others = [{}, *({k: v for k, v in s.headers.items() if is_identity_credential_header(k)}
                            for s in self.run.sessions.identities() if s.headers and s.principal_id != "anonymous")]
            shown = [(await self._ask(read, c)).body or "" for c in others[:3]]
            if not any(self._names(body) for body in shown):
                self.read = read
                return True
        return False

    async def shown(self, credential: dict) -> bool:
        assert self.read is not None
        out = await self._ask(self.read, credential)
        self.page = out.body or ""
        return not refusal(out.status, self.page) and self._names(self.page)

    def _reads(self) -> Iterator[_Read]:
        """The declared probe page, then captured pages about whoever is signed in."""
        origin = ScopePolicy.origin_of(self.login.url)
        names = [n for s in self.run.sessions.identities() for n in (s.name, s.principal_id) if n and len(n) >= 3]
        yield from (found := list(super()._reads()))
        seen = {read.url for read in found}
        for c in captured(self.run):
            if (c.method or "GET").upper() == "GET" and c.response_status == 200 and ScopePolicy.origin_of(c.url) == origin \
                    and c.url not in seen and not _LOGOUT_PATH.search(urlsplit(c.url).path) \
                    and (is_self_read(c.url) or any(re.search(rf"(?<!\w){re.escape(n)}(?!\w)", c.response_body or "", re.I) for n in names)):
                seen.add(c.url)
                yield _Read(c.url, plain_headers(c))


class PasswordChecksValidator(IdentityLeg):
    name = "password_checks"
    finding_class = "default_credentials"
    finding_classes = {"default_credentials", "default credentials", "default_password", "default password",
                       "guessable_password", "guessable password"}
    cwe = "CWE-1392"
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS})
    mechanism_version = "1"
    # One account: five tries, two sessions ended, the run's own login once or twice.
    least_writes = MOST_TRIES + 4

    def __init__(self, *, allowed_hosts: Any = None, run_context: Any = None, ownership: Any = None,
                 settings: PasswordSettings | None = None):
        super().__init__(allowed_hosts=allowed_hosts, run_context=run_context, ownership=ownership)
        self.limits = settings or PasswordSettings()

    @classmethod
    def readiness(cls, q):
        from .readiness import Refusal
        if not listed_accounts(q.run_context, q.exchange.url):
            return Refusal("needs_prerequisite", "missing_identity",
                           "no account of this login is listed in engagement_terms.password_accounts")
        return cls.writes_refusal(q)

    # -- one dispatch --------------------------------------------------------------------------------

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        if held := self._held_back(finding, exchange):
            return held
        seen = [c for c in captured(self.run_context) if ScopePolicy.origin_of(c.url) == ScopePolicy.origin_of(exchange.url)]
        products = recognised([*seen, exchange])
        names = listed_accounts(self.run_context, exchange.url)
        suggested = self._suggested(exchange, seen, [p.account for p in products])
        if not names:
            return self._not_tested("no account of this login is listed in engagement_terms.password_accounts; nothing was sent" + suggested)
        own = owned_login_for(self.run_context, exchange)
        shape = _repeatable(own) if own else _captured_login(exchange)
        if isinstance(shape, str):
            return self._not_tested(shape + "; nothing was sent")
        try:
            entries = await asyncio.to_thread(read_file, self.limits.password_file) if self.limits.password_file else []
        except ValueError as exc:
            return self._not_tested(f"{exc}; nothing was sent")
        if not self._once(ScopePolicy.origin_of(shape.url) + urlsplit(shape.url).path):
            return self._skip("this login already has its verdict in this run")
        sender, keeper = self._open(finding, exchange), private_sends.Keeper()
        accounts, page_note = [], ""
        with private_sends.hiding(keeper):
            try:
                for one in names:
                    account = _Account(one)
                    accounts.append(account)
                    room = self.run_context.gate.mutating_headroom(sender.case_ref, self.name)[0]
                    if any(_same(s.name, n) for n in one for s in self.run_context.sessions.identities() if s.login) \
                            or own and any(_same(own.fields[own.user_key], n) for n in one):
                        account.reason = "it is an account of the run, whose password is known"
                    elif room < self.least_writes:
                        account.reason = f"the write ceiling leaves {room} writes, one account needs {self.least_writes}"
                    else:
                        await _AccountTries(self, sender, keeper, shape, own, account).run(
                            list(candidates(one, products, entries, self.limits.company)))
                if any(a.tries for a in accounts):
                    page_note = await self._own_login(sender, keeper, own)
            finally:
                keeper.forget()
        return self._verdict(accounts, page_note, suggested)

    def _suggested(self, exchange: HttpExchange, seen: list[HttpExchange], defaults: list[str]) -> str:
        """Accounts the run came across, for the operator to put on the list. Never tried."""
        listed = {account_name(n) for names in listed_accounts(self.run_context, exchange.url) for n in names}
        found = list(defaults)
        for c in [exchange, *seen]:
            if urlsplit(c.url).path == urlsplit(exchange.url).path:
                fields, _ = _fields(c.request_body, "")
                if (key := _key(fields, _USER_KEYS)) and isinstance(fields[key], str):
                    found.append(fields[key])
        new = list(dict.fromkeys(n for n in found if n and account_name(n) not in listed))[:5]
        return f". Seen here and not listed, so not tried: {', '.join(map(repr, new))}" if new else ""

    async def _own_login(self, sender: PlacedSender, keeper: private_sends.Keeper, own: OwnedLogin | None) -> str:
        """The run's own login once: "" when it works, else what to say first."""
        if own is None:
            return "the run has no login of its own here, so a lockout by address would not have been noticed"
        visitor, why = Visitor(sender, keeper), ""
        before = sender.sent
        try:
            await visitor.sign_in(own)
            page = _NamedTo(sender, own)
            credential = visitor.credential(own.url)
            reads = [r for r in list(page._reads())[:MOST_PAGES]] if credential else []
            for read in reads:
                page.read = read
                if await page.shown(credential):
                    return ""
            why = "gave no session of its account"
        except Stopped as stopped:
            if sender.sent == before:
                return f"the run's own login was not checked ({stopped.reason})"
            why = f"failed: {stopped.reason}"
        why = f"POSSIBLE LOCKOUT BY ADDRESS: after the tries the run's own login {why}"
        await asyncio.to_thread(password_tries.end, own.url, (), why)
        return why

    def _verdict(self, accounts: list[_Account], page_note: str, suggested: str) -> ValidationResult:
        lines = "; ".join(a.line() for a in accounts)
        locked = page_note.startswith("POSSIBLE")
        text = (f"{page_note}. {lines}" if locked else lines + (f". Note: {page_note}" if page_note else "")) + suggested
        raw = {"accounts": [{"account": a.name, "verdict": a.verdict, "reason": a.reason, "tries": a.tries,
                             **({"password": a.candidate.named} if a.candidate and a.verdict == "works" else {})} for a in accounts],
               "lockout_by_address": locked}
        works = [a for a in accounts if a.verdict == "works" and a.candidate]
        if works:
            proven = [a for a in works if not a.lead] or works
            best = next((a for a in proven if a.candidate and a.candidate.cwe == "CWE-1392"), proven[0])
            found = best.candidate
            assert found is not None
            first = f"{page_note}. " if locked else ""
            by_hand = ("Sign in by hand with the named password and note that it works. Whether the login lets any password in now and "
                       "then shows in the application's own code or log: these tries must not be repeated against the account.")
            more = {**raw, "class": found.finding_class, "cwe": found.cwe}
            if best.lead:
                return replace(self._result("not_confirmed", f"{first}Lead, not confirmed: {found.named} signs in ({found.cwe}); {best.lead}. {text}",
                                            raw={**more, "lead": True}, limitation=best.lead, manual_verification=by_hand), finding_class=found.finding_class)
            controls = sum(1 for _ in best.seen) - 1
            result = self._result(
                "confirmed", f"{first}{found.named} signs in as {best.name!r} ({found.cwe})", raw=more, confidence=0.9, manual_verification=by_hand,
                evidence=f"{found.named} opened this account 2 of 2 times, {controls} random passwords were refused; a login that lets anybody in "
                         f"now and then would look the same. A page of the application named the account to these sessions in 8 of 8 reads, "
                         f"and in none of 8 to the refused ones or a visitor. {text}")
            baseline, attack, *others = best.seen
            return replace(result, finding_class=found.finding_class, mechanism_classes=(found.finding_class,)).with_artifacts(
                baseline=artifact_id_of(baseline), attack=artifact_id_of(attack), controls=tuple(map(artifact_id_of, others)))
        if any(a.verdict in ("undecided", "not tested") for a in accounts) or locked:
            return replace(self._not_tested(text), raw_output=self._result("inconclusive", "", raw=raw).raw_output)
        return self._result("not_confirmed", f"Nothing observed: {text}. Only the named few passwords were tried", raw=raw)


class _AccountTries:
    """The tries of one listed account."""

    def __init__(self, leg: PasswordChecksValidator, sender: PlacedSender, keeper: private_sends.Keeper,
                 shape: OwnedLogin, own: OwnedLogin | None, account: _Account):
        self.own = own
        self.leg, self.sender, self.keeper, self.account, self.limits = leg, sender, keeper, account, leg.limits
        fields = {**shape.fields, shape.user_key: account.name, shape.pass_key: ""}
        listed = SimpleNamespace(name=account.name, principal_id="listed, no account of the run", session_id="", _probe=None)
        self.login = OwnedLogin(**{**shape.__dict__, "fields": fields, "session": listed})
        self.page = _NamedTo(sender, self.login)
        self.first: _Try | None = None
        self.place = secrets.randbelow(6)
        self.worked: list[Visitor] = []
        self.since = time.time()

    async def run(self, tried: list[Candidate]) -> None:
        account = self.account
        try:
            known = await asyncio.to_thread(password_tries.known, self.login.url, account.names)
            left = min(self.limits.max_tries_per_account, MOST_TRIES) - known.used
            if known.ended:
                raise _Undecided(f"ended earlier in this engagement: {known.ended}")
            if min(left, self.limits.max_tries_per_login - known.page_used) < FEWEST_TRIES:
                account.reason = (f"{known.used} tries of this account and {known.page_used} of this login are used in this "
                                  f"engagement; a proof needs {FEWEST_TRIES} more")
                return
            if not tried:
                account.reason = "no default, file entry or name to try"
                return
            if len(account.name) < 3 or not await self.page.find():
                account.reason = ("no page of the run shows whose session this is: name one in transport.session_probe.path, or give "
                                  "the run a captured page that names whoever is signed in")
                return
            await self._examine(tried[:min(MOST_CANDIDATES, left - FEWEST_TRIES + 1)])
        except _LockoutSign as sign:
            account.verdict, account.reason = "undecided", f"stopped: {sign}"
            await asyncio.to_thread(password_tries.end, self.login.url, account.names, str(sign))
        except (_Undecided, Stopped) as end:
            account.verdict, account.reason = "undecided" if account.tries else "not tested", str(end)
        except (sqlite3.Error, OSError, CountLost) as lost:
            account.reason = f"the tries cannot be counted ({lost}), so nothing more is sent"
        finally:
            await self._log_out()

    async def _examine(self, tried: list[Candidate]) -> None:
        wrong = [await self._wrong()]
        for candidate in tried:
            if (await self._try(candidate.password)).worked:
                break
        else:
            await self._mail()
            self.account.verdict = "refused"
            self.account.reason = f"{', '.join(c.named for c in tried)}: refused; other passwords were not tried"
            return
        self.account.candidate = candidate
        last = await self._repeat(candidate, wrong, first_hit=candidate is tried[0])
        await self._mail()

        def shown_to(visitor: Visitor, expected: bool) -> Callable[[], Awaitable[bool | None]]:
            async def read() -> bool:
                return await self.page.shown(visitor.credential(self.login.url)) is expected
            return read
        nobody = Visitor(self.sender, self.keeper)
        if not await reads_follow([shown_to(v, True) for v in self.worked],
                                  [shown_to(v, False) for v in (*(w.visitor for w in wrong), nobody)]):
            raise _Undecided("the page did not name the account to the sessions that signed in, and only to them, every time")
        self.account.verdict = "works"
        self.account.reason = f"{candidate.named} opened this account 2 of 2 times, {len(wrong)} random passwords were refused"
        self.account.seen = (wrong[0].out, last.out, *(w.out for w in wrong[1:]))

    async def _repeat(self, candidate: Candidate, wrong: list[_Try], first_hit: bool) -> _Try:
        """The controls and the candidate once more. After random, refused, accepted, one random and the repeat fit no
        turns of two or three. After random, accepted it takes two random ones and a login of the run between them
        and the repeat; without room or login for that the result is a lead."""
        wrong.append(await self._wrong())
        if first_hit:
            known = await asyncio.to_thread(password_tries.known, self.login.url, self.account.names)
            room = min(self.limits.max_tries_per_account, MOST_TRIES) - known.used >= 2 and self.limits.max_tries_per_login - known.page_used >= 2
            if room and self.own is not None:
                wrong.append(await self._wrong())
                if why := await self.leg._own_login(self.sender, self.keeper, self.own):
                    raise _Undecided(why)
            else:
                self.account.lead = ("servers that take turns would look the same: " + (
                    "the run has no login of its own here" if room else "there was no try left for a third random password"))
        last = await self._try(candidate.password)
        if not last.worked:
            raise _Undecided(f"{candidate.named} signed in once and not again")
        return last

    async def _wrong(self) -> _Try:
        out = await self._try(secrets.token_urlsafe(12) + "aA1!")
        if out.worked:
            raise _Undecided("a random password signs in too, so no password says anything here")
        return out

    async def _try(self, password: str) -> _Try:
        """One try: counted, sent, judged. Anything unlike the first wrong answer that is no sign-in ends the account."""
        if self.first is not None:
            await self._mail()
        await self._pause()
        self.sender.place = self.place
        await self.sender.take_place()
        why = await asyncio.to_thread(password_tries.reserve, self.login.url, self.account.names,
                                      account_limit=self.limits.max_tries_per_account, page_limit=self.limits.max_tries_per_login)
        if why:
            raise _Undecided(why)
        self.account.tries += 1
        self.keeper.keep(password)
        visitor, before = Visitor(self.sender, self.keeper), self.sender.sent
        request = self.login.request(password)
        started = time.monotonic()
        try:
            out = await visitor.send(request.method, request.url, headers=dict(request.headers), body=request.body)
        except Stopped as stopped:
            if self.sender.sent == before:
                raise                       # it was never sent: no sign of the application
            raise _LockoutSign(stopped.reason) from None
        seconds = time.monotonic() - started
        text = (out.body or "")[:100_000]
        visitor.token = {k: v for k, v in (self.login.credential_headers(out.status, out.body, out.headers) or {}).items()
                         if k.lower() != "cookie"}
        self.keeper.keep(*(v.split(" ")[-1] for v in visitor.token.values()))
        credential = visitor.credential(self.login.url)
        worked = bool(credential) and await self.page.shown(credential)
        if worked:
            self.worked.append(visitor)
        view = (out.status, _view(text.replace(password, "~")), frozenset(k.lower() for k in out.headers or {}),
                frozenset(c.name for c in visitor.jar.jar), urlsplit((out.headers or {}).get("location", "")).path, bool(visitor.token))
        this = _Try(visitor, out, worked, seconds, view)
        if sign := self._sign(out, text, this):
            raise _LockoutSign(sign)
        if self.first is None:
            self.first = this
        return this

    def _sign(self, out: Any, text: str, this: _Try) -> str:
        if sign := end_sign(out):
            return sign
        if _LIMIT_TEXT.search(text):
            return "the application counts the tries"
        if _CAPTCHA.search(text):
            return "the application asks for a captcha"
        first = self.first
        if first is None:
            return ""
        if this.seconds > first.seconds + 1.0 and this.seconds > 2 * first.seconds:
            return "the application answers more slowly than at the first try"
        if this.worked or this.view == first.view:
            return ""
        if _SECOND_FACTOR.search(text[:5000]):
            return "the application asks for a second factor"
        return "an answer was unlike the one to the first wrong password"

    async def _pause(self) -> None:
        """`pause_seconds` between two tries at one login, over all accounts of the run."""
        last = self.leg.run_context.probed_inputs.setdefault("password_checks_last", {})
        wait = last.get("at", 0.0) + self.limits.pause_seconds - time.monotonic()
        if last and wait > 0:
            await _sleep(wait)
        last["at"] = time.monotonic()

    async def _mail(self) -> None:
        room = mailroom(self.leg.run_context)
        if not room.settings.enabled or await room.ready():
            return
        address = room.address_of(self.account.name) or next(
            (a for a in room.settings.addresses.values() if _same(a, self.account.name)), "")
        for mail in await room.mails_for(address, self.since) if address else ():
            if _LOCK_MAIL.search(" ".join(mail.header("subject")) + " " + mail.text[:20_000]):
                raise _LockoutSign("a mail about the tries or a lockout arrived")

    async def _log_out(self) -> None:
        """Ends each session that signed in, by the way the page itself or a capture shows. Nothing else is opened."""
        for visitor in self.worked:
            note = "a session was left open: no captured page shows how to log out"
            with contextlib.suppress(Stopped):
                credential = visitor.credential(self.login.url)
                still = await self.page.shown(credential)
                ways = _logout_requests(self.page.page, self.page.read.url if self.page.read else self.login.url) or [
                    ((c.method or "GET").upper(), c.url, c.request_body or None) for c in captured(self.leg.run_context)
                    if _LOGOUT_PATH.search(urlsplit(c.url).path) and ScopePolicy.origin_of(c.url) == ScopePolicy.origin_of(self.login.url)]
                if not still:
                    note = ""
                elif ways:
                    method, url, body = ways[0]
                    note = "a session may be left open: the logout did not end it"
                    await visitor.send(method, url, headers={"Content-Type": "application/x-www-form-urlencoded"} if body else {}, body=body)
                    note = note if await self.page.shown(visitor.credential(self.login.url)) else ""
            if note and note not in self.account.notes:
                self.account.notes.append(note)


def _same(a: object, b: object) -> bool:
    return account_name(str(a or "")) == account_name(str(b or ""))


def listed_accounts(run: Any, url: str) -> list[tuple[str, ...]]:
    """The accounts the engagement terms list for the login at this address."""
    terms = getattr(run.target_policy, "terms", None) or engagement_terms.current()

    def place(address: str) -> tuple[str, str]:
        return ScopePolicy.origin_of(address), urlsplit(address).path.rstrip("/") or "/"
    return [names for login, names in terms.password_accounts if place(login) == place(url)]


def _captured_login(exchange: HttpExchange) -> OwnedLogin | str:
    """The login as it was captured, without its password; or why it cannot be repeated."""
    if (exchange.method or "").upper() != "POST":
        return "the captured request is no login sent with POST"
    kind = next((v for k, v in (exchange.request_headers or {}).items() if k.lower() == "content-type"), "")
    fields, form = _fields(exchange.request_body, kind)
    user, password = _key(fields, _USER_KEYS), _key(fields, _PASS_KEYS)
    if not user or not password:
        return "the captured request is no login with a name and a password"
    kind = kind or ("application/json" if form == "json" else "application/x-www-form-urlencoded")
    return _repeatable(OwnedLogin(session=None, method=(exchange.method or "").upper(), url=exchange.url, fields=fields, kind=form, content_type=kind,
                                  user_key=user, pass_key=password))


def _repeatable(login: OwnedLogin) -> OwnedLogin | str:
    if login.method != "POST":
        return "a login is tried only where it is sent with POST"
    if any(_ONE_TIME.search(str(name)) for name in login.fields):
        return "the login carries a one-time value or a captcha, which a repeat would send wrong"
    return login


__all__ = ["PasswordChecksValidator", "PasswordSettings", "listed_accounts"]
