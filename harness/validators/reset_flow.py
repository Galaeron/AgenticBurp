"""Walks a password-reset flow for accounts the run owns, and the five ways it can go wrong.

`Walk` holds one class of one dispatch: it asks for a mail, waits for it in the run's mailbox (mail_sink), sets a
password with its token and logs in. A status or a friendly page decides nothing: a token "worked" when a login with
the password it set opens the session of that account (session_owner). Before a flaw counts, attacks and controls go
out three times each in a secret random order (random_order), each attack with a password of its own.

The original password is put back at the end, through the account page when the captures show it, else with a new
reset mail, and its login is checked. When that fails, nothing more is sent for any class of this run.
"""
from __future__ import annotations

import asyncio
import json
import re
import secrets
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlencode

from harness import private_sends
from harness.access_shown import refusal
from harness.mail_sink import Mail, Mailroom, MailsSpent, digest
from harness.run_context_requests import TypedRequest
from harness.run_context_scope import ScopePolicy
from .owned_login import OwnedLogin
from .probe_leg import Sender, Stopped
from .random_order import random_order, shuffled
from .reset_known import _ID_KEY, Known, Link, Place, code_in, host_of, made_up, stated_expiry, token_links
from .session_owner import MISSING, SessionOwner

LEG = "reset_flow"
POISON, REUSE, SWAP, NO_TOKEN, OUTLIVES = CASES = (
    "reset_link_poisoning", "reset_token_reuse", "reset_account_swap", "reset_without_token", "reset_token_outlives_change")
REPEATS = 3                     # attacks, and as many controls: every one is a write
CONFIRMED, LEAD, CLEAR, OPEN = "confirmed", "lead", "clear", "open"
# The names a proxy or a framework reads the site's own host from, asked one at a time.
HOST_HEADERS = ("Host", "X-Forwarded-Host", "Forwarded", "X-Host", "X-Original-Host", "X-Forwarded-Server",
                "X-HTTP-Host-Override")
# Mails a class needs at least, without the one that puts a password back.
MAILS = {POISON: 2 + 2 * REPEATS, REUSE: 1, SWAP: 1 + REPEATS, NO_TOKEN: 1, OUTLIVES: REPEATS}
_LOCKED = re.compile(r"(?:account|user)[^.<]{0,40}(?:locked|disabled|suspended|blocked)|too many[^.<]{0,30}"
                     r"(?:attempt|request|login|reset|tr(?:y|ies))", re.I)
_CAPTCHA = re.compile(r"captcha|cf-turnstile", re.I)


class Undecided(Stopped):
    """This class cannot be decided; the message says why."""


class Note:
    """What evidence keeps of an answer in this flow."""
    withheld = "[body withheld: it may hold a reset token or a session] "

    def __call__(self, status: int, body: str) -> str:
        return f"{len(body)} characters"


@dataclass
class Settings:
    enabled: bool = False
    max_requests: int = 60
    max_wait_seconds: int = 0

    @classmethod
    def of(cls, section: Any) -> "Settings":
        out = cls(enabled=getattr(section, "enabled", False) is True)
        for name, least, most in (("max_requests", 20, 200), ("max_wait_seconds", 0, 3600)):
            value = getattr(section, name, None)
            if value is not None:
                setattr(out, name, max(least, min(int(value), most)))
        return out


@dataclass
class State:
    """What the leg keeps on the run."""
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    closed: set[tuple[str, str]] = field(default_factory=set)
    seen: set[int] = field(default_factory=set)         # mails that answered an earlier request
    ours: set[str] = field(default_factory=set)         # every host name of ours that was sent
    broken: str = ""                                    # a password that could not be put back


@dataclass
class Account:
    login: OwnedLogin
    address: str
    owner: Any = None
    current: str = field(default="", repr=False)                    # the password that last logged in
    tried: list[str] = field(default_factory=list, repr=False)      # what a request since then may have set
    credential: dict = field(default_factory=dict, repr=False)
    taken: list[str] = field(default_factory=list, repr=False)      # every one a request set, or did not refuse to
    wrong: int = 0                  # wrong logins since the last right one: some applications lock an account at three
    refuses: bool = False           # the login page was seen to refuse a password
    lax: bool = False               # it was seen to take one that nobody set

    @property
    def name(self) -> str:
        return self.login.label

    @property
    def login_name(self) -> str:
        return str(self.login.fields.get(self.login.user_key) or "")


@dataclass
class Verdict:
    kind: str
    text: str
    facts: dict = field(default_factory=dict)
    guardrail: Any = None
    baseline: Any = None
    attack: Any = None
    control: Any = None


@dataclass
class Asked:
    """One request for a mail, and the mail it brought."""
    out: Any
    mail: Mail = field(repr=False)
    link: Link | None = None
    host: str = ""                  # ours, when the request named one

    def facts(self) -> dict:
        shown = dict(self.mail.facts())
        if self.link is not None:
            shown |= {"link_host": self.link.host or "(a code, no link)", "token": digest(self.link.token)}
        return shown


class Wire(Sender):
    """probe_leg's sender. While `going_home` is set, the reads beside a login go out after a cancel too.
    `total`: every request of this check, by which a server in front may choose who answers."""
    going_home = False
    total = 0

    async def request(self, request: Any, session_ref: str | None = None, *, counted: bool = True, cleanup: bool = False) -> Any:
        self.total += 1
        return await super().request(request, session_ref, counted=counted, cleanup=cleanup or self.going_home)


class Walk:
    def __init__(self, run: Any, exchange: Any, case_ref: str, room: Mailroom, known: Known, state: State,
                 keeper: private_sends.Keeper, settings: Settings):
        self.wire = Wire(run, LEG, exchange, case_ref, settings.max_requests)
        self.run, self.room, self.known, self.state, self.keeper, self.settings = run, room, known, state, keeper, settings
        self.used: list[Account] = []
        self.unverified = False         # a password was set again, and no login could show it
        self.place: int | None = None   # where the next deciding login goes, see _prove
        self.failed = ""                # which side of a proof ended it
        self.last: dict[str, Any] = {}
        self.sleep: Callable[[float], Awaitable[Any]] = asyncio.sleep

    # -- sends ---------------------------------------------------------------------------------------

    async def _send(self, method: str, url: str, headers: dict, body: str, *, credential: dict | None = None,
                    host: str = "", undo: str = "") -> Any:
        request = TypedRequest(method, url, headers=dict(headers), body=body or None, restore_ref=undo, answer_note=Note(),
                               host_name=host, random_name=bool(host))
        ref = None
        if credential:
            ref = f"{LEG}-{secrets.token_hex(6)}"
            self.run.sessions.register(ref, ref, headers=credential, allowed_origins=[url], ephemeral=True)
        try:
            out = await self.wire.request(request, ref, counted=not undo and method != "GET", cleanup=bool(undo))
        finally:
            if ref:
                await self.run.sessions.unregister(ref)
        text = out.body or ""
        if _LOCKED.search(text):
            raise Undecided("the application says the account is locked or was asked too often")
        if _CAPTCHA.search(text):
            raise Undecided("the application asks for a captcha")
        return out

    async def sign_in(self, account: Account, password: str, undo: str = "") -> bool:
        """Whether this password opens this account's own session; if so, it is taken for the one that holds."""
        credential = await self._opens(account, password, undo)
        if credential:
            account.current, account.credential = password, credential
            account.tried.clear()
        return bool(credential)

    async def _opens(self, account: Account, password: str, undo: str = "") -> dict:
        """The credential of this account's own session, or {}."""
        request = account.login.request(password)
        out = await self._send(request.method, request.url, request.headers, request.body or "", undo=undo)
        self.last["login"] = out
        credential = account.login.credential_headers(out.status, out.body, out.headers)
        if refusal(out.status, out.body or "") or not credential:
            account.wrong, account.refuses = account.wrong + 1, True
            return {}
        self.keeper.keep(*credential.values(), *(v.partition(" ")[2] or v.partition("=")[2] for v in credential.values()))
        if account.owner is None:                   # the first login, with the declared password
            account.owner = SessionOwner(self.wire, account.login)
            await account.owner.learn(credential)
        mine = await account.owner.same(credential)
        if mine is None:
            raise Undecided(MISSING)
        if not mine:
            account.wrong, account.refuses = account.wrong + 1, True
            return {}
        account.wrong = 0
        return credential

    async def _steady(self, account: Account) -> None:
        """A right login before a third wrong one in a row."""
        if account.wrong >= 2:
            await self.sign_in(account, account.current)

    async def begin(self, account: Account) -> None:
        """The declared login works, and the run can tell whose session a login opens."""
        self.keeper.keep(account.login.password)
        if not await self.sign_in(account, account.login.password):
            raise Undecided(f"the declared login of run identity {account.name!r} did not work")
        self.used.append(account)

    async def ask(self, account: Account, header: str = "", undo: str = "") -> Asked:
        """Ask for a reset mail for this account; `header` names our own host in it. Its mail is the first one for
        the address since that moment that answered no earlier request."""
        assert self.known.ask is not None
        step, ours, extra = self.known.ask, "", {}
        if header:
            ours = f"agb{secrets.token_hex(8)}.invalid"
            self.state.ours.add(ours)
            extra = {} if header == "Host" else {header: f"host={ours}" if header == "Forwarded" else ours}
        try:
            since = await self.room.slot()
        except MailsSpent as spent:
            raise Undecided(str(spent)) from None
        headers = {k: v for k, v in step.headers.items() if k.lower() != header.lower()}
        out = await self._send(step.method, step.url, {**headers, **extra},
                               step.body(account.address if step.by_address else account.login_name),
                               host=ours if header == "Host" else "", undo=undo)

        def fits(mail: Mail) -> bool:
            if mail.number in self.state.seen:
                return False
            named = {host_of(u) for u in (*mail.links, *mail.other_urls)} & self.state.ours
            return named <= {ours}                  # another one of ours: the late answer to an earlier request
        mail = await self.room.wait_for(account.address, since, fits)
        if mail is None:
            raise Undecided(f"no mail for run identity {account.name!r} arrived within {self.room.settings.wait_seconds:g} s")
        self.state.seen.add(mail.number)
        links = token_links(mail.links)
        link = next((got for got in links if got.host == ours), None) if ours else None
        link = link or (links[0] if links else None)
        if link is None and (code := code_in(mail.text)):
            link = Link("", "", Place("body", ""), code)
        if link is not None:
            self.keeper.keep(link.token)
        return Asked(out, mail, link, ours)

    async def token(self, account: Account, undo: str = "") -> Asked:
        asked = await self.ask(account, undo=undo)
        if asked.link is None:
            raise Undecided("the mail carries no token the check can read")
        return asked

    def _named(self, account: Account) -> str:
        """What the request that sets the password calls this account."""
        assert self.known.set is not None
        key = self.known.set.user_key
        if not key:
            return ""
        if _ID_KEY.search(key):
            if not account.owner.subject:
                raise Undecided(f"the request names the account by {key!r}, which the run does not know for {account.name!r}")
            return str(account.owner.subject)
        by_mail = "@" in str(self.known.set.fields.get(key) or "") or "mail" in key.lower()
        return account.address if by_mail else account.login_name

    async def set_password(self, token: str | None, password: str, account: Account, holder: Account | None = None,
                           undo: str = "") -> Any:
        """The captured request with this token, for `account`. `holder`: whose token it is, if another's."""
        assert self.known.set is not None
        step = self.known.set
        self.keeper.keep(password)
        touched = [a for a in (account, holder) if a is not None]
        for each in touched:
            each.tried.append(password)
        url, body = step.request(token, password, self._named(account))
        return _noted(await self._send(step.method, url, step.headers, body, undo=undo), password, touched)

    async def sets(self, token: str | None, account: Account, holder: Account | None = None, side: str = "attack") -> bool:
        """Whether a new password goes in with this token: only a login with it says so. After a plain refusal no
        attack logs in: it could not be confirmed, and a wrong login may lock the account. A control always does."""
        password = _password()
        answer = await self.set_password(token, password, account, holder)
        if _says_no(answer) and side != "control":
            return False
        await self._take_place()
        worked = await self.sign_in(account, password)
        self.last[side] = self.last["login"]
        return worked

    async def change(self, account: Account, password: str, undo: str = "", holds: str = "") -> Any:
        """The account page's own password change, in the session of the last login. `holds`: the current password."""
        assert self.known.change is not None
        exchange, (_where, kind, fields, current, new, again) = self.known.change
        filled = {**fields, current: holds or account.current, new: password, **({again: password} if again else {})}
        headers = {k: v for k, v in (exchange.request_headers or {}).items()
                   if k.lower() not in ("content-length", "host", "authorization", "cookie")}
        self.keeper.keep(password)
        account.tried.append(password)
        method = (exchange.method or "POST").upper()
        return _noted(await self._send(method, exchange.url, headers, json.dumps(filled) if kind == "json" else urlencode(filled),
                                       credential=account.credential, undo=undo), password, [account])

    async def _prove(self, attack: Callable[[], Awaitable[bool]], control: Callable[[], Awaitable[bool]],
                     account: Account | None = None, cost: int = 0, seen: bool = True) -> bool:
        """Attacks and controls, REPEATS each, in a secret random order; every one must be its own side's.

        `account`: whose logins decide (None: no login does); `cost`: the writes of the six turns. Two or three
        servers that take turns, one of which lets anybody in, could give that pattern too often. So the order never
        alternates strictly, which excludes turns by login; and the logins that decide a side stand at places 0, 1
        and 2 (mod 6) of all requests, so that no turn by request serves one side with one server. Harmless reads of
        the start page fill the gaps.

        Three controls never follow each other: each is a wrong login. Where no attack was `seen` to work yet, one
        goes first, so that a sound application gets one wrong login and no more. A right login goes before a
        turn that could be the third wrong one, as far as the ceiling pays for it."""
        def fits(order: list[bool]) -> bool:
            return (any(a == b for a, b in zip(order, order[1:])) and (seen or order[0])
                    and not any(not (a or b or c) for a, b, c in zip(order, order[1:], order[2:])))
        order = random_order(REPEATS)
        while account is not None and not fits(order):
            order = random_order(REPEATS)
        spare = self.run.gate.mutating_headroom(self.wire.case_ref, LEG)[0] - cost
        places = {True: shuffled(REPEATS), False: shuffled(REPEATS)}
        for attacking in order:
            if account is not None and account.wrong >= 2 and spare > 0:
                spare -= 1
                await self._steady(account)
            self.place = places[attacking].pop() if account is not None else None
            if not await (attack if attacking else control)():
                self.failed = "attack" if attacking else "control"
                return False
        return True

    async def _take_place(self) -> None:
        if self.place is not None:
            while self.wire.total % 6 != self.place:
                await self._send("GET", ScopePolicy.origin_of(self.wire.exchange.url) + "/", {}, "")
        self.place = None

    async def _refused(self, account: Account, password: str) -> bool:
        """The control: a password nobody set does not log in."""
        await self._take_place()
        refused = not await self._opens(account, password)
        account.lax = account.lax or not refused
        self.last["control"] = self.last["login"]
        return refused

    async def _made_up(self, token: str, account: Account, holder: Account | None = None) -> bool:
        """The control: a made-up token of the same shape sets nothing."""
        return not await self.sets(made_up(token), account, holder, side="control")

    def _unproven(self, what: str, facts: dict) -> Verdict:
        if self.failed == "control":
            return Verdict(OPEN, "a made-up token, or a password nobody set, was taken as well, so nothing can be told apart", facts)
        return Verdict(LEAD, f"{what} once, and not again when it was repeated", facts)

    def _found(self, text: str, facts: dict, baseline: Any) -> Verdict:
        return Verdict(CONFIRMED, text, facts, baseline=baseline, attack=self.last.get("attack"), control=self.last.get("control"))

    # -- the classes -----------------------------------------------------------------------------------

    async def check(self, case: str, account: Account, other: Account | None) -> Verdict:
        if case == POISON:
            return await self.poison(account)
        if case == SWAP:
            assert other is not None
            return await self.swap(account, other)
        return await {REUSE: self.reuse, NO_TOKEN: self.no_token, OUTLIVES: self.outlives}[case](account)

    async def _plain(self, account: Account) -> Asked:
        """The flow from start to end, before anything is changed."""
        await self.begin(account)
        asked = await self.token(account)
        assert asked.link is not None
        if not await self.sets(asked.link.token, account, side="baseline"):
            raise Undecided("the plain flow did not work: the password set with the mail's token does not log in")
        return asked

    async def poison(self, account: Account) -> Verdict:
        plain = await self.ask(account)
        link = plain.link
        assert self.known.ask is not None
        if link is None or not link.url:
            return Verdict(CLEAR if link else OPEN, "the mail carries a code and no link" if link else
                           "the mail carries no link with a token", {"plain": plain.facts()})
        if link.host != host_of(self.known.ask.url) and not self.run.scope.in_scope(link.url):
            return Verdict(OPEN, f"the plain mail's link goes to {link.host!r}, not to the target itself, so its own host cannot "
                                 "be told from another", {"plain": plain.facts()})
        tried: dict[str, str] = {}
        facts = {"plain": plain.facts(), "headers": tried}

        def taken(asked: Asked) -> bool:
            got = asked.link
            return bool(got and asked.host and got.host == asked.host and got.place == link.place)
        leads = []
        for header in HOST_HEADERS:
            if self.room.left < 1:
                tried[header] = "not tested (mail_sink.max_mails)"
                continue
            asked = await self.ask(account, header)
            if not taken(asked):
                elsewhere = asked.host in {host_of(u) for u in (*asked.mail.links, *asked.mail.other_urls)}
                tried[header] = "only another address in the mail" if elsewhere else "not taken"
                leads += [header] if elsewhere else []
                continue
            tried[header] = "in the link"
            facts["poisoned"] = asked.facts()
            if self.room.left < 2 * REPEATS:
                return Verdict(LEAD, f"with our host in {header} the mailed link went to it; the proof needs {2 * REPEATS} more "
                                     f"mails and {self.room.left} are left (mail_sink.max_mails)", facts)

            async def attack(name: str = header) -> bool:
                again = await self.ask(account, name)
                self.last["attack"] = again.out
                return taken(again)

            async def control() -> bool:
                again = await self.ask(account)
                self.last["control"] = again.out
                return bool(again.link and again.link.host == link.host)
            if await self._prove(attack, control):
                return self._found(f"the host in {header} becomes the host of the mailed link, which carries the reset token",
                                   facts, plain.out)
            return Verdict(LEAD, f"with our host in {header} the mailed link went to it once, and not each time", facts)
        if leads:
            return Verdict(LEAD, f"our host in {', '.join(leads)} changes an address in the mail that carries no token", facts)
        open_headers = [h for h, said in tried.items() if said.startswith("not tested")]
        return Verdict(CLEAR, "the mailed link keeps the target's host" + (
            f"; not tested, for want of mails: {', '.join(open_headers)}" if open_headers else ""),
            facts | ({"partial": True} if open_headers else {}))

    async def reuse(self, account: Account) -> Verdict:
        asked = await self._plain(account)
        assert asked.link is not None
        token = asked.link.token
        facts = {"mail": asked.facts(), "expiry": ""}
        baseline = self.last["baseline"]
        if await self.sets(token, account):
            facts["expiry"] = self._expiry_said(asked)
            if await self._prove(lambda: self.sets(token, account), lambda: self._made_up(token, account), account, 12):
                return self._found("a used token sets another password, and that password logs in", facts, baseline)
            return self._unproven("a used token set another password", facts)
        said = stated_expiry(asked.mail.text, token)
        if said is None or said + 2 > self.settings.max_wait_seconds or self.room.left < 1 + self._spare(account):
            facts["expiry"] = self._expiry_said(asked)
            return Verdict(CLEAR, "a used token sets no second password", facts)
        late = await self.token(account)
        assert late.link is not None
        await self.sleep(said + 2)
        if await self.sets(late.link.token, account):
            facts["expiry"] = f"stated: {said} s; a token still set a password after that"
            return Verdict(LEAD, f"a used token sets no second password; an unused one still worked after the {said} s it is "
                                 "said to last (seen once)", facts)
        facts["expiry"] = f"stated: {said} s; refused after that"
        return Verdict(CLEAR, "a used token sets no second password, and an unused one ends when it says", facts)

    def _expiry_said(self, asked: Asked) -> str:
        assert asked.link is not None
        said = stated_expiry(asked.mail.text, asked.link.token)
        return ("not tested: neither the mail nor the token states one" if said is None else
                f"stated: {said} s; not tested (validators.reset_flow.max_wait_seconds is {self.settings.max_wait_seconds})")

    async def swap(self, account: Account, other: Account) -> Verdict:
        await self.begin(other)
        plain = await self._plain(account)
        baseline = self.last["baseline"]
        assert plain.link is not None
        spent = plain.link.token
        facts = {"mail": plain.facts(), "accounts": [account.name, other.name]}

        async def attack() -> bool:
            asked = await self.token(account)
            assert asked.link is not None
            return await self.sets(asked.link.token, other, account)
        if await self._prove(attack, lambda: self._made_up(spent, other, account), other, 15,
                             seen=False):
            return self._found(f"a token mailed to {account.name!r} sets the password of {other.name!r}, whose login then takes it",
                               facts, baseline)
        if self.failed == "control":
            return self._unproven("", facts)
        return Verdict(CLEAR, "a token mailed to one account does not set another account's password", facts)

    async def no_token(self, account: Account) -> Verdict:
        assert self.known.set is not None
        asked = await self._plain(account)
        assert asked.link is not None
        baseline = self.last["baseline"]
        tried: dict[str, str] = {}
        facts = {"mail": asked.facts(), "tried": tried}
        ways: list[tuple[str, Callable[[], str | None]]] = [("an empty token", lambda: ""),
                                                          ("a made-up token of the same shape", lambda: made_up(asked.link.token))]  # type: ignore[union-attr]
        if self.known.set.token.where != "path":
            ways.insert(0, ("no token at all", lambda: None))
        for way, token in ways:
            await self._steady(account)
            if not await self.sets(token(), account):
                tried[way] = "refused"
                continue
            tried[way] = "taken"
            if await self._prove(lambda t=token: self.sets(t(), account),       # type: ignore[misc]
                                 lambda: self._refused(account, _password()), account, 9):
                return self._found(f"the password is set with {way}, and it logs in", facts, baseline)
            return self._unproven(f"the password was set with {way}", facts)
        return Verdict(CLEAR, "without the mailed token no password is set", facts)

    async def outlives(self, account: Account) -> Verdict:
        await self.begin(account)
        facts: dict[str, Any] = {}
        baseline = self.last["login"]
        assert self.known.set is not None
        shape = self.known.set.captured_token

        async def attack() -> bool:
            asked = await self.token(account)
            assert asked.link is not None
            facts.setdefault("mail", asked.facts())
            changed = _password()
            answer = await self.change(account, changed)
            if not await self.sign_in(account, changed) or _says_no(answer):
                raise Undecided("the account page's own password change did not work, so nothing outlived it")
            return await self.sets(asked.link.token, account)

        async def control() -> bool:
            wrong = _password()
            if not facts.get("made_up_refused"):
                await self.set_password(made_up(shape), wrong, account)
                facts["made_up_refused"] = await self._refused(account, wrong)
                return bool(facts["made_up_refused"])
            return await self._refused(account, wrong)
        if await self._prove(attack, control, account, 19, seen=False):
            return self._found("a token asked for before the password was changed on the account page still sets a password, "
                               "which logs in", facts, baseline)
        if self.failed != "attack":
            return self._unproven("", facts)
        if self.room.left < 2 + self._spare(account):
            return Verdict(CLEAR, "a password change ends the tokens asked for before it (whether the plain flow works was not "
                                  "seen: mail_sink.max_mails)", facts | {"partial": True})
        # The plain flow has to work, or the refusal above says nothing. It also shows what a newer token does to an older one.
        older, newer = await self.token(account), await self.token(account)
        assert older.link is not None and newer.link is not None
        same = older.link.token == newer.link.token
        if not same and await self.sets(older.link.token, account):
            facts["older_token"] = "still valid after a newer one was asked for (an observation, not a finding)"
        elif await self.sets(newer.link.token, account):
            facts["older_token"] = "the same token was mailed twice" if same else "ended by the newer one"
        else:
            raise Undecided("the plain flow did not work: the password set with the mail's token does not log in")
        return Verdict(CLEAR, "a password change ends the tokens asked for before it", facts)

    # -- putting it back -----------------------------------------------------------------------------------

    def _spare(self, _account: Account) -> int:
        """Mails kept back for the way home."""
        return 0 if self.known.change is not None else 1

    async def put_back(self) -> str:
        """Every account gets its own password back, checked by its login; the sentence about it. "" when none was touched."""
        said: list[str] = []
        self.wire.going_home = True
        for account in self.used:
            original = account.login.password
            if not account.taken and not account.tried:
                continue
            why = ""
            try:
                done = await self._put_back(account, original)
            except Stopped as stopped:
                done, why = False, f" ({stopped.reason})"
            if not done:
                self.state.broken = (f"PASSWORD NOT RESTORED: run identity {account.name!r} is left with a changed password "
                                     f"(not recorded here){why}; reset it by hand")
                said.insert(0, self.state.broken)
            elif account.lax:
                self.unverified = True
                said.append(f"the password of {account.name!r} was set again, and could not be verified because this login "
                            "accepts any password")
            else:
                said.append(f"the original password of {account.name!r} is back and logs in")
        return "; ".join(said)

    async def _put_back(self, account: Account, original: str) -> bool:
        undo = f"{LEG}:{account.name}"
        # A login proves nothing where any password opens it: one wrong password is tried, unless one was refused already.
        if not account.lax and (not account.refuses or self.failed == "control"):
            account.lax = bool(await self._opens(account, _password(), undo))
        if account.lax:
            return await self._set_again(account, original, undo)
        # Which password holds now: the last one that logged in, unless a request since then may have set another.
        for password in dict.fromkeys([account.current, *reversed(account.tried[-3:]), original] if account.tried else []):
            if password and await self.sign_in(account, password, undo=undo):
                break
        else:
            if account.tried:
                return False
        if account.current == original:
            return True
        if self.known.change is not None:
            await self.change(account, original, undo=undo)
            if await self.sign_in(account, original, undo=undo):
                return True
        return not _says_no(await self._by_mail(account, original, undo)) and await self.sign_in(account, original, undo=undo)

    async def _set_again(self, account: Account, original: str, undo: str) -> bool:
        """The same ways home, for a login that cannot tell which password holds: whether one was not refused."""
        if self.known.change is not None:
            for holds in list(dict.fromkeys([*reversed(account.taken), original]))[:4]:
                if not _says_no(await self.change(account, original, undo=undo, holds=holds)):
                    return True
        return not _says_no(await self._by_mail(account, original, undo))

    async def _by_mail(self, account: Account, password: str, undo: str) -> Any:
        if self.known.set is None:
            raise Undecided("no capture sets a password")
        asked = await self.token(account, undo=undo)
        assert asked.link is not None
        return await self.set_password(asked.link.token, password, account, undo=undo)


def _noted(answer: Any, password: str, accounts: list[Account]) -> Any:
    """`answer`, once each account knows whether this password may hold now: not after a plain refusal."""
    for account in accounts:
        if not _says_no(answer):
            account.taken.append(password)
        elif password in account.tried:
            account.tried.remove(password)
    return answer


def _says_no(out: Any) -> bool:
    """A plain refusal. It never proves anything, and a flaw is not confirmed against it. A redirect is none."""
    return out.status >= 400 or 200 <= out.status < 300 and bool(refusal(out.status, out.body or ""))


def _password() -> str:
    return "Av9!" + secrets.token_urlsafe(12)


def mails_needed(case: str, known: Known) -> int:
    """The mails a class needs, with those that put the passwords back where only a mail can."""
    changed = {POISON: 0, SWAP: 2}.get(case, 1)
    return MAILS[case] + (0 if known.change is not None else changed)


__all__ = ["CASES", "CLEAR", "CONFIRMED", "LEAD", "LEG", "NO_TOKEN", "OPEN", "OUTLIVES", "POISON", "REUSE", "SWAP", "Account",
           "Settings", "State", "Undecided", "Verdict", "Walk", "mails_needed"]
