"""The password-reset flow from the request to the login, with a mailbox of the run's own.

Off by default (validators.reset_flow). Only for run identities with a declared login
(role.login) and a declared address (mail_sink.addresses). Five cases, one per finding class:

  reset_link_poisoning     a host header decides where the mailed link points. Each header alone, with a
                           random host of ours. Proven by a mail whose link has our host and the token.
                           The link is read, never opened.
  reset_token_reuse        a used token sets a second password, and that password logs in.
  reset_token_not_revoked  a token asked for before the password was changed on the account page (or
                           past its own stated lifetime) still sets a password that logs in.
  reset_account_swap       a token of identity A sets the password of identity B, both of the run.
  reset_token_unchecked    a password is set with a made-up, an empty or no token.

A status or a friendly page proves nothing: a mail that arrived does, or a login that works and is the
account's own (session_owner.py), repeated in a random order against a wrong password
(random_order.py). Controls first: the declared login works, a wrong password does not, the plain flow
works, a made-up token does not. A page that fails one ends undecided.

The password is put back at the end, by the account page or by one more reset, and the declared login
is checked. If that fails, the result says so first and no check of the run asks for a mail any more.
Mails and tokens are untrusted and secret: results hold an address, a time, a host and a digest.
"""
from __future__ import annotations

import asyncio
import json
import re
import secrets
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit, urlencode

from harness import global_throttle, guardrails, mail_sink, run_changes, scope_lock
from harness.control_outcome import CONTROL_HELD, CONTROL_NOT_RUN, INCONCLUSIVE, PARTIAL_COVERAGE
from harness.intermediary_block import intermediary_block, throttled
from harness.models import Finding, HttpExchange
from harness.run_context_requests import TypedRequest
from harness.run_context_scope import ScopePolicy
from harness.security import is_identity_credential_header
from . import effects as fx
from .base import ValidationResult, Validator
from .owned_login import OwnedLogin, owned_logins
from .password_change_validator import change_shape, query_carries_password
from .probe_inputs import captured
from .probe_leg import Sender, Stopped
from .random_order import follows, shuffled
from .readiness import Ready, Refusal
from .reset_shapes import Ask, SetPassword, ask_shape, code_of, lifetime, set_shape, token_of
from .send_failures import write_shortfall
from .session_owner import MISSING, SessionOwner

NAME = "reset_flow"
POISONING, REUSE, NOT_REVOKED = "reset_link_poisoning", "reset_token_reuse", "reset_token_not_revoked"
SWAP, UNCHECKED = "reset_account_swap", "reset_token_unchecked"
CWE = {POISONING: "CWE-640", REUSE: "CWE-640", NOT_REVOKED: "CWE-640", SWAP: "CWE-639", UNCHECKED: "CWE-640"}
PROOF_REPEATS = 3           # a side: every login and every request for a mail is a write
# The writes of each case at most: requests for a mail, new passwords and logins, the restore included.
WRITES_NEEDED = {POISONING: 14, REUSE: 18, NOT_REVOKED: 19, SWAP: 18, UNCHECKED: 20}
# How a header names the host a request was for. One at a time; the Host header itself first.
HOST_HEADERS = (("Host", ""), ("X-Forwarded-Host", "{}"), ("Forwarded", "host={}"), ("X-Host", "{}"),
                ("X-Forwarded-Server", "{}"))
_BLOCKED = re.compile(r"too many (?:requests|attempts)|account (?:is |has been )?(?:temporarily )?(?:locked|blocked|disabled)|"
                      r"locked out|captcha (?:is )?(?:required|invalid|failed|missing)|(?:solve|complete|enter) the captcha|"
                      r"try again (?:later|in \d)", re.I)


class Undecided(Exception):
    """The case ends without a verdict; the text says why."""

    def __init__(self, why: str, guardrail: Any = None):
        super().__init__(why)
        self.why, self.guardrail = why, guardrail


@dataclass(frozen=True)
class Received:
    """A mail that answers one request, with the token it carries."""
    mail: mail_sink.Mail = field(repr=False)
    token: str = field(repr=False)
    link: str = field(repr=False)
    sent: Any = field(repr=False)       # the outcome of the request that asked for it

    @property
    def host(self) -> str:
        return mail_sink.Link(self.link).host

    def facts(self) -> dict[str, str]:
        return self.mail.facts(self.link, self.token)


@dataclass
class Case:
    """What came of one case."""
    verdict: str = "undecided"          # confirmed | held | lead | undecided
    text: str = ""
    notes: list[str] = field(default_factory=list)
    mails: list[dict] = field(default_factory=list)
    baseline: Any = None
    attack: Any = None
    controls: list[Any] = field(default_factory=list)
    guardrail: Any = None


async def in_any_order(*steps: Callable[[], Awaitable[None]]) -> None:
    """The steps, in a secret random order: a login that answers by turns fits no fixed one."""
    for n in shuffled(len(steps)):
        await steps[n]()


def new_password() -> str:
    return "Av9!" + secrets.token_urlsafe(12)


class Account:
    """One run identity: its login, its address, and which password it has now."""

    def __init__(self, login: OwnedLogin, address: str, owner: SessionOwner):
        self.login, self.address, self.owner = login, address, owner
        self.current: str | None = login.password      # None when nothing known logs in
        self.tried: list[str] = []                     # every password asked for, newest last
        self.artifacts: list[str] = []                 # of the requests that may have changed it

    @property
    def label(self) -> str:
        return self.login.label

    @property
    def username(self) -> str:
        return str(self.login.fields.get(self.login.user_key) or "")


class Flow:
    """The requests of one case, for one finding."""

    def __init__(self, leg: "ResetFlowValidator", finding: Finding, exchange: HttpExchange, ask: Ask,
                 change: SetPassword | None, box: mail_sink.MailBox):
        self.leg, self.run, self.ask_form, self.set_form, self.box = leg, leg.run_context, ask, change, box
        self.case_ref = finding.finding_id or ""
        self.sender = Sender(self.run, NAME, exchange, self.case_ref, cap=60)
        self.ledger = mail_sink.ledger_of(self.run)
        self.accounts: list[Account] = []
        self.known: set[str] = set()                    # the mails that answer an earlier request
        self.issued: dict[str, str] = {}                # token -> digest, of every mail so far
        self.other_hosts: set[str] = set()              # hosts of ours seen in a mail outside its link
        origin = ScopePolicy.origin_of(ask.exchange.url)
        self.page = next((c for c in captured(self.run) if ScopePolicy.origin_of(c.url) == origin
                          and (shape := change_shape(c)) is not None and shape[0] == "body"
                          and not query_carries_password(c.url)), None)
        self.case = Case()

    # -- sending ---------------------------------------------------------------------------
    async def send(self, request: TypedRequest, *, credential: dict | None = None, account: Account | None = None) -> Any:
        """One request, charged to the finding. An undo (its restore_ref) goes out after a cancel, too."""
        undo, ref = bool(request.restore_ref), None
        if credential:
            ref = f"{NAME}-{secrets.token_hex(4)}"
            self.run.sessions.register(ref, ref, headers=credential, allowed_origins=[request.url], ephemeral=True)
        try:
            await global_throttle.acquire(self.run)
            out = await self.run.target_transport().execute(
                request, capability=NAME, session_ref=ref, case_ref=self.case_ref, max_redirects=0,
                allow_cancelled_cleanup=undo)
        finally:
            if ref:
                await self.run.sessions.unregister(ref)
        if not out.executed:
            raise Undecided(f"a request was not sent ({out.error or out.outcome})", guardrails.from_outcome(out))
        if not out.ok or out.status is None:
            raise Undecided("the target did not answer a request")
        text = out.body or ""
        sign = throttled(out.status) or (f"a {vendor} page answered" if (vendor := intermediary_block(text)) else "")
        if not sign and (out.status in (401, 403, 409, 422, 423) or len(text) < 2000) and (said := _BLOCKED.search(text)):
            sign = f"the target says {said.group(0).lower()!r}"
        if sign and not undo:
            for one in ([account] if account else self.accounts):
                self.ledger.ended[one.address] = sign
            raise Undecided(f"{sign}; nothing more is asked for this account")
        return out

    async def sign_in(self, account: Account, password: str, undo: str = "") -> dict | None:
        """The credentials a login with this password hands out, or None."""
        request = account.login.request(password)
        request.restore_ref = undo
        out = await self.send(request, account=account)
        return account.login.credential_headers(out.status, out.body, out.headers)

    async def works(self, account: Account, password: str, undo: str = "") -> bool:
        """Whether this password logs in as the account itself."""
        credential = await self.sign_in(account, password, undo)
        if credential is None:
            return False
        try:
            same = await account.owner.same(credential)
        except Stopped as e:
            raise Undecided(e.reason, e.guardrail) from None
        if same is None:
            raise Undecided(MISSING)
        return same

    async def proven(self, account: Account, password: str) -> bool:
        """The new password against a wrong one, in a random order."""
        async def right() -> bool:
            return await self.works(account, password)

        async def wrong() -> bool:
            return await self.sign_in(account, new_password()) is None
        return await follows(right, wrong, PROOF_REPEATS) is True

    # -- the steps of the flow ---------------------------------------------------------------
    async def start(self, account: Account, *, wrong: bool = True) -> None:
        """The declared login works, its session can be told from others, and a wrong password does not log in."""
        self.accounts.append(account)

        async def refuses() -> None:
            if wrong and await self.sign_in(account, new_password()) is not None:
                raise Undecided("a wrong password logs in as well: this login proves nothing")

        async def takes() -> None:
            right = await self.sign_in(account, account.login.password)
            if right is None:
                raise Undecided(f"the declared login of run identity {account.label!r} does not work")
            try:
                await account.owner.learn(right)
            except Stopped as e:
                raise Undecided(e.reason, e.guardrail) from None
            if not account.owner.subject and account.owner.read is None:
                raise Undecided(MISSING)
        await in_any_order(takes, refuses)

    async def old_mail(self, account: Account) -> None:
        """What is in the mailbox before the first request answers none of ours."""
        self.known |= {m.key for m in await self.box.mails(account.address, 0.0)}

    async def ask(self, account: Account, headers: dict[str, str] | None = None, host: str = "", undo: str = "") -> Received | None:
        """Ask for one reset mail and wait for it. None when none came in time."""
        if (why := self.ledger.why_ended(account.address)) and not undo:
            raise Undecided(why)
        if not await self.ledger.take(self.box.settings) and not undo:
            raise Undecided(f"the run has asked for its {self.box.settings.max_mails} mails (mail_sink.max_mails)")
        request = self.ask_form.request(account.address, account.username, headers)
        request.host_name, request.random_name, request.restore_ref = host, bool(host), undo
        since = time.time()
        out = await self.send(request, account=account)

        def answers(mail: mail_sink.Mail) -> Received | None:
            if mail.key in self.known:
                return None
            for link in mail.links:
                if link.kind == "link" and (token := token_of(link.url, self.set_form)):
                    return Received(mail, token, link.url, out)
            code = code_of(mail.text, self.set_form)
            return Received(mail, code, "", out) if code else None
        got = await self.box.wait(account.address, since, answers, self.box.settings.wait_seconds)
        if got is not None:
            self.known.add(got.mail.key)
            self.case.mails.append(got.facts())
        return got

    async def set(self, account: Account, token: str | None, password: str, *, named: Account | None = None, undo: str = "") -> Any:
        """Send the new password with this token. Whatever is answered, a login decides what happened."""
        assert self.set_form is not None
        target = named or account
        name = self.name_for(target)
        target.tried.append(password)
        out = await self.send(self.set_form.request(token, password, name, undo), account=account)
        target.artifacts.append(out.artifact_id)
        return out

    def name_for(self, account: Account) -> str | None:
        """What this identity is called where the captured request names an account; None where it names none."""
        form = self.set_form
        if form is None or not form.account_in:
            return None
        if "@" in form.account:
            return account.address if "@" not in account.username else account.username
        if form.account.isdigit() and not account.username.isdigit():
            if account.owner.subject.isdigit():
                return account.owner.subject
            raise Undecided(f"the number run identity {account.label!r} has in this application is not known")
        return account.username

    async def change(self, account: Account, old: str, new: str, undo: str = "") -> Any:
        """Change the password on the account page, with a session of the old one."""
        assert self.page is not None
        shape = change_shape(self.page)
        assert shape is not None
        _, kind, fields, current_key, new_key, repeat = shape
        credential = await self.sign_in(account, old, undo)
        if credential is None:
            raise Undecided("the account page needs a session, and the current password hands out none")
        values = {**fields, current_key: old, new_key: new, **({repeat: new} if repeat else {})}
        headers = {k: v for k, v in (self.page.request_headers or {}).items()
                   if k.lower() not in ("host", "content-length") and not is_identity_credential_header(k)}
        account.tried.append(new)
        out = await self.send(TypedRequest((self.page.method or "POST").upper(), self.page.url, headers=headers,
                                           body=json.dumps(values) if kind == "json" else urlencode(values), restore_ref=undo),
                              credential=credential, account=account)
        account.artifacts.append(out.artifact_id)
        return out

    async def plain(self, account: Account) -> Received:
        """The flow as it is meant: a mail, a new password, a login with it."""
        got = await self.ask(account)
        if got is None:
            raise Undecided("no reset mail arrived for the declared address")
        first = new_password()
        self.case.baseline = await self.set(account, got.token, first)
        if not await self.works(account, first):
            raise Undecided("the plain flow did not set a password that logs in, so nothing can be told from it")
        account.current = first
        return got

    async def made_up_is_refused(self, account: Account, named: Account | None = None) -> None:
        """A token nobody issued must not set a password; else the token is not what decides."""
        assert self.set_form is not None
        password, target = new_password(), named or account
        out = await self.set(account, self.set_form.forged(), password, named=named)
        if await self.works(target, password):
            target.current = password
            raise Undecided(f"a made-up token sets a password as well: see {UNCHECKED}")
        self.case.controls.append(out)

    # -- putting it back -----------------------------------------------------------------------
    async def settle(self) -> str:
        """Every account back to its declared password. What is wrong, "" when nothing is."""
        failed = []
        for account in self.accounts:
            if not account.tried:
                continue
            why = await self._restore(account)
            run_changes.mark_restore(self.run, account.artifacts, ok=not why,
                                     detail=why or "the declared password logs in again")
            if why:
                failed.append(f"the password of run identity {account.label!r} is not the declared one any more ({why}); "
                              f"set it by hand")
        if failed:
            self.ledger.ended[""] = "an earlier check could not put a password back"
        return "; ".join(failed)

    async def _restore(self, account: Account) -> str:
        original, why = account.login.password, ""
        ref = f"{NAME}_restore:{account.label}"
        ways: list[Callable[[], Awaitable[None]]] = []

        async def by_page() -> None:
            await self.change(account, account.current or account.tried[-1], original, ref)

        async def by_mail() -> None:
            got = await self.ask(account, undo=ref)
            if got is None:
                raise Undecided("no mail came for the reset that puts it back")
            await self.set(account, got.token, original, undo=ref)
        if self.page is not None and account.current is not None:
            ways.append(by_page)
        if self.set_form is not None:
            ways.append(by_mail)
        if account.current == original or account.current is None:
            ways.insert(0, self._nothing)       # perhaps nothing changed: look first
        for way in ways:
            try:
                await way()
                if await self.works(account, original, ref):
                    account.current = original
                    return ""
                why = "it was sent and does not log in"
            except (Undecided, mail_sink.MailSinkError) as e:
                why = str(e)
            except Exception as e:  # boundary: the next way back is tried; the last failure is reported as RESTORE FAILED
                why = f"{type(e).__name__}"
        return why

    @staticmethod
    async def _nothing() -> None:
        """No request: the login that follows says whether one is needed."""


class ResetFlowValidator(Validator):
    name = NAME
    active = True
    results_name_mechanism = True
    finding_classes = {
        POISONING, "password reset poisoning", "password reset link poisoning", "reset link poisoning",
        "host header poisoning of password reset",
        REUSE, "password reset token reuse", "reset token reuse", "reset token not single use",
        NOT_REVOKED, "reset token not revoked", "password reset token not invalidated", "reset token not invalidated",
        SWAP, "password reset for another account", "password reset account takeover",
        UNCHECKED, "reset token not checked", "password reset without token", "missing reset token validation",
    }
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS})

    def __init__(self, *, allowed_hosts: list[str] | None = None, timeout: float = 10.0, run_context: Any = None,
                 mailbox: mail_sink.MailBox | None = None, max_wait_seconds: float = 0.0):
        self.allowed_hosts = list(allowed_hosts or [])
        self.timeout = float(timeout)
        self.run_context = run_context
        self.mailbox = mailbox or mail_sink.MailBox(mail_sink.Settings())
        self.max_wait_seconds = max(0.0, float(max_wait_seconds))

    # -- routing -------------------------------------------------------------------------------
    def applies(self, finding: Finding, exchange: HttpExchange) -> bool:
        return super().applies(finding, exchange) and (ask_shape(exchange) is not None or set_shape(exchange) is not None)

    def claims_class(self, finding: Finding, exchange: HttpExchange | None = None) -> bool:
        return Validator.applies(self, finding, exchange)  # type: ignore[arg-type]

    @classmethod
    def readiness(cls, q: Any) -> Refusal | Ready | None:
        q.mechanism = f"{NAME}.random_order"
        if ask_shape(q.exchange) is None:
            return Refusal("unsupported", "unsupported_boundary", "needs the captured request that asks for a password reset")
        box = getattr(q.validator, "mailbox", None)
        if why := box.unavailable() if box is not None else "no mailbox is configured (mail_sink.enabled)":
            return Refusal("needs_prerequisite", "missing_mailbox", why)
        if q.writes_refused_by_run:
            return Refusal("policy_denied", "mutating_policy_denied",
                           f"a reset is a write: needs allow_mutating_replay and mutating_ceiling_by_check.{NAME} >= "
                           f"{max(WRITES_NEEDED.values())}")
        return None

    @staticmethod
    def case_of(label: str) -> str:
        """Which case a finding's class asks for."""
        from harness.categories import canonicalize
        named = canonicalize((label or "").strip().lower()) or ""
        return named if named in CWE else ""

    # -- one validation --------------------------------------------------------------------------
    def _result(self, case: str, status: str, summary: str, **kw: Any) -> ValidationResult:
        raw = {"case": case, "cwe": CWE.get(case, ""), **kw.pop("raw", {})}
        return ValidationResult(NAME, status, case or UNCHECKED, summary=summary, evidence=kw.pop("evidence", "") or summary,
                                raw_output=json.dumps(raw, sort_keys=True),
                                mechanism_classes=(case,) if status == "confirmed" else (), **kw)

    def _skip(self, case: str, why: str, guardrail: Any = None) -> ValidationResult:
        return self._result(case, "skipped", f"{why}; nothing was sent", limitation=why,
                            guardrail=guardrail.to_dict() if guardrail else None)

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        case, run = self.case_of(finding.vulnerability_class), self.run_context
        if self.allowed_hosts and not scope_lock.host_in_scope(exchange.url, self.allowed_hosts):
            return self._skip(case, f"host {urlsplit(exchange.url).hostname!r} out of scope", guardrails.make("scope"))
        if not case:
            return self._skip(case, "the finding names no case of the reset flow")
        gate = run.gate.config
        if not gate.active_enabled:
            return self._skip(case, "active validation is off (validators.active_enabled)", guardrails.make("active_disabled"))
        if not gate.allow_mutating_replay:
            return self._skip(case, "a password reset is a write; it needs validators.allow_mutating_replay",
                              guardrails.make("mutating_replay_off"))
        if why := self.mailbox.unavailable():
            return self._skip(case, why)
        ask, change = self._forms(exchange)
        if ask is None:
            return self._skip(case, "the run holds no captured request that asks for a password reset")
        if change is None and case != POISONING:
            return self._skip(case, "the run holds no captured request that sets a password with a reset token")
        ledger = mail_sink.ledger_of(run)
        accounts = [(login, address) for login in owned_logins(run)
                    if ScopePolicy.origin_of(login.url) == ScopePolicy.origin_of(ask.exchange.url)
                    and not query_carries_password(login.url)
                    and (address := self.mailbox.settings.address_of(login.label, login.session.principal_id))]  # type: ignore[attr-defined]
        accounts = [(login, address) for login, address in accounts if not ledger.why_ended(address)]
        wanted = 2 if case == SWAP else 1
        if len(accounts) < wanted:
            ended = next(iter(ledger.ended.values()), "")
            return self._skip(case, f"needs {wanted} run identit{'y' if wanted == 1 else 'ies'} with a declared login here "
                                    f"(role.login) and a declared address (mail_sink.addresses)" + (f"; {ended}" if ended else ""))
        short = write_shortfall(run, NAME, finding.finding_id or "", "POST", WRITES_NEEDED[case], f"the case {case}")
        if short is not None:
            return self._skip(case, short[0].removesuffix("; nothing was sent"), short[1])
        flow = Flow(self, finding, exchange, ask, change, self.mailbox)
        return await self._run(flow, case, accounts)

    def _forms(self, exchange: HttpExchange) -> tuple[Ask | None, SetPassword | None]:
        """The two requests, from the finding's exchange and from what the run captured on its origin."""
        origin = ScopePolicy.origin_of(exchange.url)
        seen = [exchange, *(c for c in captured(self.run_context) if ScopePolicy.origin_of(c.url) == origin)]
        return next(filter(None, map(ask_shape, seen)), None), next(filter(None, map(set_shape, seen)), None)

    async def _run(self, flow: Flow, case: str, accounts: list[tuple[OwnedLogin, str]]) -> ValidationResult:
        steps: dict[str, Callable[..., Awaitable[None]]] = {POISONING: self._poisoning, REUSE: self._reuse, NOT_REVOKED: self._not_revoked, SWAP: self._swap,
                 UNCHECKED: self._unchecked}
        cancelled, left = False, ""
        people = [Account(login, address, SessionOwner(flow.sender, login)) for login, address in accounts[:2]]
        try:
            self.mailbox.start()
            for account in people:
                await flow.old_mail(account)
            await steps[case](flow, *people[:2 if case == SWAP else 1])
        except Undecided as e:
            flow.case.verdict, flow.case.text, flow.case.guardrail = "undecided", e.why, e.guardrail
        except mail_sink.MailSinkError as e:
            flow.case.verdict, flow.case.text = "undecided", str(e)
        except asyncio.CancelledError:
            cancelled = True
        except Exception as e:  # boundary: reported as undecided, after every password was put back
            flow.case.verdict, flow.case.text = "undecided", f"the check failed ({type(e).__name__})"
        finally:
            task = asyncio.ensure_future(flow.settle())
            try:
                left = await asyncio.shield(task)
            except asyncio.CancelledError:
                cancelled, left = True, await task
        if cancelled:
            raise asyncio.CancelledError(f"RESTORE FAILED: {left}" if left else "")
        return self._judged(flow, case, left)

    def _judged(self, flow: Flow, name: str, left: str) -> ValidationResult:
        case = flow.case
        where = f"{(flow.ask_form.exchange.method or 'POST').upper()} {urlsplit(flow.ask_form.exchange.url).path}"
        first = f"RESTORE FAILED: {left}. " if left else ""
        notes = (" " + " ".join(case.notes)) if case.notes else ""
        raw = {"endpoint": where, "mails": case.mails, "notes": case.notes,
               "identities": [a.label for a in flow.accounts], "restored": not left}
        kept = "" if left or not any(a.tried for a in flow.accounts) else " The declared password was put back and logs in."
        more: dict[str, Any] = {"raw": raw, "evidence": f"{first}{case.text}.{notes}{kept} Tokens and passwords are not recorded.",
                                "guardrail": case.guardrail.to_dict() if case.guardrail else None}
        if case.verdict == "confirmed":
            return self._result(name, "confirmed", f"{first}{case.text} ({CWE[name]})", confidence=0.9, limitation=left,
                                **more).with_artifacts(baseline=case.baseline, attack=case.attack, controls=case.controls)
        if case.verdict == "held":
            return self._result(name, "not_confirmed", f"{first}{case.text}", limitation=left,
                                control_outcome=PARTIAL_COVERAGE if case.notes and name == POISONING else CONTROL_HELD, **more)
        if case.verdict == "lead":
            return self._result(name, "not_confirmed", f"{first}Lead, not confirmed: {case.text}", limitation=left or case.text,
                                control_outcome=INCONCLUSIVE, manual_verification="Read the mail named here by hand.", **more)
        return self._result(name, "inconclusive", f"{first}Not decided at {where}: {case.text}", limitation=left or case.text,
                            control_outcome=CONTROL_NOT_RUN, **more)

    # -- the cases ---------------------------------------------------------------------------------
    async def _poisoning(self, flow: Flow, account: Account) -> None:
        case, target = flow.case, urlsplit(flow.ask_form.exchange.url).hostname or ""
        if await flow.sign_in(account, account.login.password) is None:
            raise Undecided(f"the declared login of run identity {account.label!r} does not work")
        room = flow.ledger.left(flow.box.settings) - 1 - 2 * PROOF_REPEATS
        if room < 1:
            raise Undecided(f"the run may ask for {flow.ledger.left(flow.box.settings)} more mails and this case needs "
                            f"{2 + 2 * PROOF_REPEATS} at least (mail_sink.max_mails)")
        plain = await flow.ask(account)
        if plain is None:
            raise Undecided("no reset mail with a token arrived for the declared address")
        case.baseline = plain.sent
        own = plain.host
        if not own:
            raise Undecided("the mail carries a code and no link")
        if own != target.lower() and not self.run_context.scope.in_scope(plain.link):
            raise Undecided("the link of the plain request does not point to the application itself but to another host, "
                            "as a click-tracking or shortening service does")
        domain = self._domain(target)
        headers = [h for h in HOST_HEADERS if h[0] != "Host" or domain]
        if not domain:
            case.notes.append("The Host header was not tested: a random name is sent only below a domain of the scope.")
        if len(headers) > room:
            case.notes.append(f"Not tested, the run's mails do not reach (mail_sink.max_mails): "
                              f"{', '.join(name for name, _ in headers[room:])}.")
        lead = ""
        for name, form in headers[:room]:
            verdict, got = await self._pointed(flow, account, name, form, domain)
            if verdict is not True:
                lead = lead or (f"with {name} set, a host of ours appears in the mail, but not in the link with the token" if got else "")
                continue

            async def ours(name: str = name, form: str = form) -> bool | None:
                hit, mail = await self._pointed(flow, account, name, form, domain)
                case.attack = mail.sent if isinstance(mail, Received) else case.attack
                return hit

            async def theirs() -> bool | None:
                mail = await flow.ask(account)
                if mail is None:
                    return None
                case.controls.append(mail.sent)
                return mail.host == own
            if await follows(ours, theirs, PROOF_REPEATS) is True:
                case.verdict = "confirmed"
                case.text = (f"The {name} header decides where the password-reset link points: with a random host of ours in it, the "
                             f"mail to run identity {account.label!r} had a link to that host with the reset token, {PROOF_REPEATS + 1} "
                             f"times of {PROOF_REPEATS + 1}, each with a host of its own; without it the link pointed to {own}. "
                             f"The link was read, not opened")
                return
            lead = lead or f"with {name} set the link pointed to a host of ours, but not in every repeat"
        case.verdict, case.text = ("lead", lead) if lead else (
            "held", f"The reset link points to {own} whatever host the request names "
                    f"({', '.join(name for name, _ in headers[:room])})")

    def _domain(self, host: str) -> str:
        """The domain below which a random name may be sent as Host (run_context_send.host_name_refusal)."""
        scope = self.run_context.scope
        entries = [e.host or "" for e in map(scope_lock.parse_scope_entry, filter(None, getattr(scope, "hosts", None) or scope.allowed_hosts))
                   if e and not re.fullmatch(r"[\d.]*|.*:.*", e.host or "")]
        named = next((e for e in entries if e == host.lower()), "") or next(iter(entries), "")
        parent = named.partition(".")[2]
        return parent if "." in parent else named if "." in named else ""

    async def _pointed(self, flow: Flow, account: Account, header: str, form: str, domain: str
                       ) -> tuple[bool | None, Any]:
        """(whether the mail's token link has the random host sent in this header, the mail that shows
        it, or True when the host appears elsewhere in it); None when no mail came."""
        ours = f"r{secrets.token_hex(6)}.{domain}" if header == "Host" else f"r{secrets.token_hex(6)}.invalid"
        got = await (flow.ask(account, host=ours) if header == "Host" else flow.ask(account, {header: form.format(ours)}))
        if got is None:
            return None, None
        if got.host == ours:
            return True, got
        hit = next((link for link in got.mail.links if link.kind == "link" and link.host == ours
                    and token_of(link.url, flow.set_form) == got.token), None)
        if hit is not None:
            return True, got
        return False, any(link.host == ours for link in got.mail.links)

    async def _reuse(self, flow: Flow, account: Account) -> None:
        case = flow.case
        self._mails_for(flow, 1)
        await flow.start(account)
        first = await flow.plain(account)
        second = new_password()
        works = False

        async def refused() -> None:
            await flow.made_up_is_refused(account)

        async def used_again() -> None:
            nonlocal works
            case.attack = await flow.set(account, first.token, second)
            if works := await flow.works(account, second):
                account.current = second
        await in_any_order(refused, used_again)
        if works:
            if not await flow.proven(account, second):
                raise Undecided("the second password logged in once, but not each time")
            case.verdict = "confirmed"
            case.text = (f"A used password-reset token works again: the token of one mail to run identity {account.label!r} set a "
                         f"password, then a second one, and the second one logs in. A made-up token did not")
        else:
            case.verdict = "held"
            case.text = "A used password-reset token did not set a second password that logs in"
            await self._older(flow, account)
        self._note_lifetime(flow, first)

    async def _older(self, flow: Flow, account: Account) -> None:
        """An observation: whether a token still works after a newer one was asked for. It sets the declared
        password, so that what works also puts it back."""
        case = flow.case
        if flow.ledger.left(flow.box.settings) < 2 + (flow.page is None):
            case.notes.append("Whether an older token works beside a newer one was not tested (mail_sink.max_mails).")
            return
        older, newer = await flow.ask(account), await flow.ask(account)
        if older is None or newer is None:
            case.notes.append("Whether an older token works beside a newer one was not tested: a mail did not arrive.")
            return
        if older.token == newer.token:
            case.notes.append("Asked twice, the application sent the same token while it was valid.")
            return
        original = account.login.password
        await flow.set(account, older.token, original)
        if await flow.works(account, original):
            account.current = original
            case.notes.append("Observation: a token still set the password after a newer one was asked for.")
            return
        await flow.set(account, newer.token, original)
        if await flow.works(account, original):
            account.current = original
        case.notes.append("A token did not work any more after a newer one was asked for.")

    async def _not_revoked(self, flow: Flow, account: Account) -> None:
        case = flow.case
        if flow.page is None and not self.max_wait_seconds:
            raise Undecided("the run holds no captured change of a password on the account page, and a stated lifetime is not "
                            "waited out (validators.reset_flow.max_wait_seconds)")
        self._mails_for(flow, 1 if flow.page is not None else 2)
        await flow.start(account)
        token = await flow.ask(account)
        if token is None:
            raise Undecided("no reset mail arrived for the declared address")
        case.baseline = token.sent
        if flow.page is not None:
            changed = new_password()
            await flow.change(account, account.login.password, changed)
            if not await flow.works(account, changed):
                raise Undecided("the captured change on the account page did not set a password that logs in")
            account.current = changed
            after = "the password was changed on the account page"
            self._note_lifetime(flow, token)
        else:
            seconds = lifetime(token.mail.text, token.token)
            if seconds is None or seconds > self.max_wait_seconds:
                raise Undecided("the mail states no lifetime" if seconds is None else
                                f"the mail states a lifetime of {seconds:g} s, and validators.reset_flow.max_wait_seconds is "
                                f"{self.max_wait_seconds:g}")
            await asyncio.sleep(seconds + 1.0)
            after = f"the {seconds:g} s it was said to work had passed"
        password, works = new_password(), False

        async def refused() -> None:
            await flow.made_up_is_refused(account)

        async def late() -> None:
            nonlocal works
            case.attack = await flow.set(account, token.token, password)
            if works := await flow.works(account, password):
                account.current = password
        await in_any_order(refused, late)
        if works:
            if not await flow.proven(account, password):
                raise Undecided("the password set with the old token logged in once, but not each time")
            case.verdict = "confirmed"
            case.text = (f"A password-reset token still works after {after}: it set a password of run identity {account.label!r} "
                         f"that logs in. A made-up token did not")
            return
        await self._flow_still_works(flow, account)
        case.verdict, case.text = "held", f"A password-reset token did not work any more after {after}"

    async def _swap(self, flow: Flow, one: Account, other: Account) -> None:
        case = flow.case
        assert flow.set_form is not None
        if not flow.set_form.account_in:
            raise Undecided("the captured request that sets the password names no account besides the token")
        self._mails_for(flow, 1)
        await flow.start(other)
        await flow.start(one, wrong=False)
        token = await flow.ask(one)
        if token is None:
            raise Undecided("no reset mail arrived for the declared address")
        case.baseline = token.sent
        password, works = new_password(), False
        one.tried.append(password)          # an application that goes by the token changes the first one

        async def refused() -> None:
            await flow.made_up_is_refused(one, named=other)

        async def swapped() -> None:
            nonlocal works
            case.attack = await flow.set(one, token.token, password, named=other)
            if works := await flow.works(other, password):
                other.current = password
        await in_any_order(refused, swapped)
        if works:
            if not await flow.proven(other, password):
                raise Undecided("the other identity's new password logged in once, but not each time")
            case.verdict = "confirmed"
            case.text = (f"A password-reset token of run identity {one.label!r} sets the password of {other.label!r}: with the name of "
                         f"{other.label!r} in the request, {other.label!r} logs in with the new password. A made-up token did not do it")
            return
        if await flow.sign_in(one, password) is not None:
            one.current = password
            case.verdict, case.text = "held", "The token decides whose password is set: the request's account name changed nothing"
            return
        last = new_password()
        await flow.set(one, token.token, last)
        if await flow.sign_in(one, last) is None:
            raise Undecided("neither identity's password was set, not even with the token's own account: the flow does not work here")
        one.current = last
        case.verdict, case.text = "held", "A token with another account's name set no password, and with its own account's name it did"

    async def _unchecked(self, flow: Flow, account: Account) -> None:
        case = flow.case
        assert flow.set_form is not None
        self._mails_for(flow, 1)
        await flow.start(account)
        await flow.plain(account)
        kinds: list[tuple[str, str | None]] = [("a made-up token", flow.set_form.forged())]
        if flow.set_form.token_in != "path":
            kinds += [("an empty token", ""), ("no token at all", None)]
        tried = []
        for text, token in kinds:
            password = new_password()
            tried.append((text, password, await flow.set(account, token, password)))
        if account.current is not None and await flow.works(account, account.current):
            case.verdict = "held"
            case.text = f"No password was set with {', '.join(text for text, _, _ in tried)}"
            return
        account.current = None
        hit = tried[-1]
        for one in tried[:-1]:
            if await flow.works(account, one[1]):
                hit = one
                break
        if not await flow.proven(account, hit[1]):
            raise Undecided("the password stopped working, and none of those sent logs in each time")
        account.current = hit[1]
        case.verdict, case.attack = "confirmed", hit[2]
        case.controls = [sent for _, _, sent in tried if sent is not hit[2]]
        case.text = (f"A password is set with {hit[0]}: run identity {account.label!r} logs in with it, and with no wrong one. "
                     f"Whoever knows an account's name sets its password")

    # -- what the cases share --------------------------------------------------------------------------
    @staticmethod
    def _mails_for(flow: Flow, needed: int) -> None:
        """`needed` mails of the case, and one more where only a reset puts the password back."""
        needed += flow.page is None
        if flow.ledger.left(flow.box.settings) < needed:
            raise Undecided(f"the run may ask for {flow.ledger.left(flow.box.settings)} more mails and this case needs "
                            f"{needed} (mail_sink.max_mails)")

    @staticmethod
    async def _flow_still_works(flow: Flow, account: Account) -> None:
        """A refused token says something only where a good one works; the good one puts the password back."""
        fresh = await flow.ask(account)
        original = account.login.password
        if fresh is not None:
            await flow.set(account, fresh.token, original)
            if await flow.works(account, original):
                account.current = original
                return
        raise Undecided("a new token did not work either, so the refused one says nothing")

    def _note_lifetime(self, flow: Flow, got: Received) -> None:
        seconds = lifetime(got.mail.text, got.token)
        flow.case.notes.append("The mail states no lifetime of its token." if seconds is None else
                               f"The token is said to work for {seconds:g} s; not waited out "
                               f"(validators.reset_flow.max_wait_seconds is {self.max_wait_seconds:g}).")


__all__ = ["CWE", "ResetFlowValidator", "WRITES_NEEDED"]
