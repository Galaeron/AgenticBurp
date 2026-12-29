"""A value of a form that becomes a header of the mail the application sends (CWE-93).
validators.mail_header, off by default.

Only a captured form whose mail goes to declared addresses of the run (mail_sink.addresses): the request names its
recipients and every address in it is declared, or the operator says so for a form that names none (`own_forms`).

  survey   one request with a random word in each text field. The run's mailbox shows which of them reach a header
  ask      in such a field, or in one that holds an address: a line break and `X-<random>: <random>`
  Bcc      where no such header arrives, a line break and a second declared address as Bcc: its copy arrives or not

Confirmed when the mail that arrived has the header as a header of its own, three times beside three controls in a
secret random order. Every request has a name and a value of its own, and a control holds them without the line break.
The name and value are random, so chance cannot make them a header; the mailbox decides, never a status. A mail whose
text shows the line, or a header that folds or encodes it, proves nothing.

`header_injection` judges the headers of HTTP answers; a finding of a mail header by the model stays with it.
"""
from __future__ import annotations

import asyncio
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote_plus, urlsplit

from harness.mail_sink import Mail, Mailroom, MailsSpent, mailroom
from harness.models import Finding, HttpExchange
from . import effects as fx
from .base import ValidationResult
from .injection_targets import _name_words, current_value, mutate, param_targets
from .probe_inputs import writes_left
from .probe_leg import ProbeLeg, Sender, Stopped, Tried
from .random_order import follows, out_of_step
from .readiness import Ready, Refusal
from .value_probe import word

LEG = "mail_header"
FINDING_CLASS = "mail_header_injection"
CWE = "CWE-93"
REPEATS = 3                         # a side: every one is a write and a mail
BREAKS = (("CR LF", "\r\n"), ("LF", "\n"))
LEAST = 1 + len(BREAKS) + 2 * REPEATS       # requests, and mails, for the survey, one field and its proof
MAX_FIELDS = 3
_CAP = 20
_GRACE = 1.0                        # what a second copy of a mail may take after the first (seconds)

_ADDRESS = re.compile(r"[A-Za-z0-9._%+'-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
_TO = frozenset("to recipient recipients invitee invitees invite friend friends guest cc bcc addressee sendto".split())
_MAIL_WORD = frozenset("email mail address emails addresses".split())
_SENDS = re.compile(r"invit|share|friend|refer|recommend|forward|send|notify", re.I)
_NOT_TEXT = re.compile(r"csrf|xsrf|token|nonce|captcha|passw|secret|^_", re.I)
_CAPTCHA = re.compile(r"captcha|cf-turnstile", re.I)


def _path(exchange: HttpExchange) -> str:
    return urlsplit(exchange.url).path.rstrip("/") or "/"


def addresses_in(exchange: HttpExchange) -> set[str]:
    """Every mail address the request holds, wherever it stands."""
    text = [unquote_plus(exchange.url), exchange.request_body or "", unquote_plus(exchange.request_body or "")]
    text += [current_value(exchange, *t) for t in param_targets(exchange)]
    return {a.lower() for t in text for a in _ADDRESS.findall(t)}


def recipients(exchange: HttpExchange) -> set[str]:
    """The addresses in the inputs that say who gets the mail."""
    found: set[str] = set()
    sends = _SENDS.search(_path(exchange)) is not None
    for loc, name in param_targets(exchange):
        words = set(_name_words(name))
        if words & _TO or (sends and words & _MAIL_WORD and not words & {"from", "sender", "reply"}):
            found |= {a.lower() for a in _ADDRESS.findall(current_value(exchange, loc, name))}
    return found


def mail_form(exchange: HttpExchange, own_forms: Iterable[str] = ()) -> bool:
    """A captured POST that names the recipient of a mail, or one the operator lists."""
    return (exchange.method or "").upper() == "POST" and bool(param_targets(exchange)) and (
        _path(exchange) in {p.rstrip("/") or "/" for p in own_forms} or bool(recipients(exchange)))


def _everywhere(mail: Mail) -> str:
    return "\n".join([*(v for _, v in mail.headers), mail.text])


@dataclass(frozen=True)
class Line:
    """One header of our own: its name and value are new for each request."""
    name: str = field(default_factory=lambda: f"X-{word()}")
    value: str = field(default_factory=word)

    def __str__(self) -> str:
        return f"{self.name}: {self.value}"

    def heads(self, mail: Mail) -> bool:
        return self.name.lower() in mail.own_lines and any(v.startswith(self.value) for v in mail.header(self.name))


class _Form:
    """The captured form under test: what is sent, and what of it arrives."""

    def __init__(self, sender: Sender, exchange: HttpExchange, room: Mailroom, cost: int):
        self.sender, self.exchange, self.room = sender, exchange, room
        self.cost = cost                    # mails one request makes, as far as the run has seen
        self.used: list[Line] = []
        self.uncopied: list[str] = []       # words of the controls whose copy must not come

    async def send(self, values: dict[tuple[str, str], str], more: int = 0) -> tuple[Any, float]:
        """(the answer, the moment from which its mail can arrive)."""
        changed = self.exchange
        for (loc, name), value in values.items():
            url, body = mutate(changed, loc, name, value)
            changed = changed.model_copy(update={"url": url, "request_body": body})
        if self.room.left < self.cost + more:
            raise Stopped(f"the run's {self.room.settings.max_mails} mails are used up (mail_sink.max_mails)")
        since = 0.0
        try:
            for _ in range(self.cost + more):
                since = await self.room.slot()
        except MailsSpent as spent:
            raise Stopped(str(spent)) from None
        return await self.sender.send(changed.url, changed.request_body), since

    async def arrived(self, since: float, fits: Callable[[Mail], bool]) -> Mail | None:
        return await self.room.wait_for("", since, fits)

    def headed_before(self, mail: Mail) -> bool:
        """A late mail of an earlier request."""
        return any(line.name.lower() in mail.own_lines for line in self.used)


@dataclass
class _Hit:
    out: Any
    mail: Mail | None
    fits: bool


class MailHeaderValidator(ProbeLeg):
    name = LEG
    finding_classes = {FINDING_CLASS, "mail header injection"}
    finding_class = FINDING_CLASS
    cwe = CWE
    least_writes = LEAST
    takes_ownership = False
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS})
    mechanism_version = "1"

    def __init__(self, *, allowed_hosts=None, run_context=None, own_forms: Iterable[str] = ()):
        super().__init__(allowed_hosts=allowed_hosts, run_context=run_context)
        self.own_forms = tuple(own_forms or ())

    @classmethod
    def readiness(cls, q):
        if not mail_form(q.exchange, getattr(q.settings, "own_forms", None) or ()):
            return Refusal("unsupported", "not_a_mail_form", "needs a captured form that names the recipient of its mail")
        config = q.gate_config
        if config is None or not config.allow_mutating_replay or LEG not in (config.mutating_ceiling_by_check or {}) \
                or q.run_context.gate.mutating_headroom(None, LEG)[2] < LEAST:
            return Refusal("policy_denied", "mutating_policy_denied",
                           f"every request sends a mail: needs allow_mutating_replay and mutating_ceiling_by_check.{LEG} "
                           f">= {LEAST}")
        q.mechanism = f"{LEG}.random_order"
        return Ready("a form that mails an address of the run")

    def applies(self, finding: Finding, exchange: HttpExchange) -> bool:
        return super().applies(finding, exchange) and mail_form(exchange, self.own_forms)

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        run = self.run_context
        if run is None:
            return self._skip("it needs the run's transport and its mailbox")
        if not mail_form(exchange, self.own_forms):
            return self._skip("no captured form that names the recipient of its mail")
        if not finding.finding_id:
            return self._skip("the finding has no id to count its writes against")
        if held := self._held_back(finding, exchange):
            return held
        room = mailroom(run)
        declared = set(room.settings.addresses.values())
        if strange := addresses_in(exchange) - declared:
            return self._skip(f"{len(strange)} address(es) in the captured request are not in mail_sink.addresses, and mail "
                              "goes to declared addresses only")
        if any(_CAPTCHA.search(name) for _, name in param_targets(exchange)):
            return self._skip("the captured form carries a captcha")
        if why := await room.ready():
            return self._skip(why)
        cost = max(1, len(recipients(exchange)))
        if room.left < LEAST * cost:
            return self._skip(f"it needs {LEAST * cost} mails and {room.left} of the run's {room.settings.max_mails} are left "
                              "(mail_sink.max_mails)")
        async with run.probed_inputs.setdefault((LEG, "lock"), asyncio.Lock()):
            key = (LEG, urlsplit(exchange.url)[:3])
            if key in run.probed_inputs:
                return self._skip("this form already has its verdict in this run")
            sender = self._sender(finding, exchange)
            sender.cap = _CAP
            form = _Form(sender, exchange, room, cost)
            before = room.asked
            tried = await self._fields(form, declared)
            if sender.sent and all(t.verdict != "incomplete" for t in tried):
                run.probed_inputs[key] = True
        result = self._judged(exchange, tried)
        if sender.sent:
            result.summary += (f". {sender.sent} forms were sent, at most {room.asked - before} mails, all to declared "
                               "addresses. LEFT CHANGED: what the application stored of them is still there")
        return result

    # -- the walk ------------------------------------------------------------------------------------------

    async def _fields(self, form: _Form, declared: set[str]) -> list[Tried]:
        targets = param_targets(form.exchange)
        values = {t: current_value(form.exchange, *t) for t in targets}
        texts = [t for t in targets if values[t] and not _ADDRESS.search(values[t]) and not _NOT_TEXT.search(t[1])
                 and re.search(r"[A-Za-z]", values[t]) and values[t].lower() not in ("true", "false", "on", "off")
                 and "://" not in values[t]]
        texts = texts or [t for t in targets if not values[t] and not _NOT_TEXT.search(t[1])]
        named = [t for t in targets if _ADDRESS.fullmatch(values[t].strip())]
        whole = Tried("request", "the form as a whole", "incomplete")
        try:
            heads, note = await self._survey(form, texts, values)
        except Stopped as stopped:
            whole.reason, whole.guardrail, whole.sent = stopped.reason, stopped.guardrail, form.sender.sent
            return [whole]
        if note:
            whole.reason, whole.sent = note, form.sender.sent
            return [whole]
        chosen = heads + named
        out: list[Tried] = [Tried(t[0], t[1], reason="its word reaches no header of the mail")
                            for t in texts if t not in heads]
        for i, target in enumerate(chosen):
            t = Tried(target[0], target[1], "incomplete")
            out.append(t)
            if i >= MAX_FIELDS:
                t.verdict, t.reason = "unavailable", f"the limit of {MAX_FIELDS} fields a form"
                continue
            before = form.sender.sent
            try:
                await self._field(form, t, target, values[target], target in heads, declared)
            except Stopped as stopped:
                t.reason = (t.reason + "; " if t.reason else "") + stopped.reason
                t.guardrail = stopped.guardrail
            t.sent = form.sender.sent - before
            if t.verdict == "confirmed":
                break
        return out or [Tried("request", "the form as a whole", reason="no text field and no address in it", verdict="unavailable")]

    async def _survey(self, form: _Form, texts: list, values: dict) -> tuple[list, str]:
        """(the fields whose word reached a header of the mail, why nothing can be judged)."""
        words = {t: word() for t in texts}
        out, since = await form.send({t: f"{values[t]} {w}".strip() for t, w in words.items()})
        mail = await form.arrived(since, lambda m: not words or any(w in _everywhere(m) for w in words.values()))
        if mail is None:
            return [], f"no mail of this form arrived in the run's mailbox (HTTP {out.status})"
        await form.room._sleep(min(_GRACE, form.room.settings.wait_seconds))
        same = [m for m in await form.room.mails_for("", since) if not words or any(w in _everywhere(m) for w in words.values())]
        form.cost = max(form.cost, len(same))
        return [t for t, w in words.items() if any(w in v for m in same for _, v in m.headers)], ""

    async def _field(self, form: _Form, t: Tried, target: tuple[str, str], value: str, text: bool, declared: set[str]) -> None:
        for spelled, mark in BREAKS:
            hit = await self._header(form, target, value, mark, text)
            if hit.fits:
                await self._prove(form, t, f"a {spelled} and one harmless header",
                                  lambda m=mark: self._header(form, target, value, m, text),
                                  lambda: self._header(form, target, value, "", text))
                return
        t.verdict, t.reason = "negative", "no header of ours arrived as a header of its own"
        second = next((a for a in sorted(declared) if a not in recipients(form.exchange)), "")
        if not text or not second or not recipients(form.exchange):
            return
        t.verdict = "incomplete"
        for spelled, mark in BREAKS[:1]:
            hit = await self._copy(form, target, value, mark, second)
            if hit.fits:
                await self._prove(form, t, f"a {spelled} and a second declared address as Bcc",
                                  lambda m=mark: self._copy(form, target, value, m, second),
                                  lambda: self._copy(form, target, value, "", second), more=1)
                return
        t.verdict, t.reason = "negative", "neither a header of ours nor a copy to the second address arrived"

    async def _header(self, form: _Form, target: tuple[str, str], value: str, mark: str, text: bool) -> _Hit:
        """One request; without `mark` the control: it `fits` when its mail came and has no such header."""
        line, seen = Line(), word()
        lead = f"{value} {seen}" if text else value
        sent = f"{lead}{mark}{line}" if mark else f"{lead} {line}" if text else value
        out, since = await form.send({target: sent})
        if mark:
            mail = await form.arrived(since, lambda m: line.heads(m) or text and seen in _everywhere(m))
            form.used.append(line)
            return _Hit(out, mail, mail is not None and line.heads(mail))
        mail = await form.arrived(since, lambda m: seen in _everywhere(m) if text else not form.headed_before(m))
        return _Hit(out, mail, mail is not None and not line.heads(mail))

    async def _copy(self, form: _Form, target: tuple[str, str], value: str, mark: str, second: str) -> _Hit:
        """The same with a Bcc line: the copy is a mail for the second address with this request's word."""
        seen = word()

        def ours(mail: Mail) -> bool:
            return seen in _everywhere(mail)
        # What the application writes behind the value ends up in the last line, not in the address.
        sent = (mark or " ").join([f"{value} {seen}", f"Bcc: {second}", str(Line())])
        out, since = await form.send({target: sent}, more=1)
        first = await form.arrived(since, ours)
        if first is not None and second not in first.to:
            await form.room._sleep(min(_GRACE, form.room.settings.wait_seconds))
        copy = next((m for m in await form.room.mails_for(second, since) if ours(m)), None)
        if mark:
            return _Hit(out, copy, copy is not None)
        form.uncopied.append(seen)
        return _Hit(out, first, first is not None and copy is None)

    async def _prove(self, form: _Form, t: Tried, what: str, attack: Callable, control: Callable,
                     more: int = 0) -> None:
        t.verdict = "lead"
        t.reason = f"{what} came through once"
        need, left = 2 * REPEATS, writes_left(self.run_context, self.name, form.sender.case_ref)[0]
        mails = need * (form.cost + more)
        if left < need or form.room.left < mails:
            t.reason += (f"; its proof needs {need} writes and {mails} mails, and {left} and {form.room.left} are left")
            return
        form.sender.cap = form.sender.sent + need
        hits: dict[bool, _Hit] = {}

        async def one(side: Callable, attacking: bool) -> bool:
            hits[attacking] = hit = await side()
            return hit.fits
        if await follows(lambda: one(attack, True), lambda: one(control, False),
                         order=out_of_step(REPEATS)) is not True:
            t.reason += ", but not every time"
            return
        late = [m for m in await form.room.mails_for("", 0) if len(m.to) == 1 and any(w in _everywhere(m) for w in form.uncopied)
                and m.to[0] not in recipients(form.exchange)]
        if late:
            t.reason += ", but a copy of a control arrived late"
            return
        mail = hits[True].mail
        assert mail is not None
        t.verdict, t.reason = "confirmed", ""
        t.proof = {
            "summary": f"A line break in the {t.location} field {t.name!r} adds a header to the mail the application sends "
                       f"({what})",
            "evidence": f"{what} in {t.name!r}: the mails in the run's own mailbox carried it as a header of its own, three of "
                        f"three times; three of three controls, the same words without the line break, did not. Secret random "
                        f"order, random names and values. Last mail: {mail.facts()}. Whoever may send this form can "
                        "add recipients or change what the mail says.",
            "baseline": hits[False].out, "attack": hits[True].out, "controls": (hits[False].out,)}


__all__ = ["CWE", "FINDING_CLASS", "LEAST", "LEG", "MailHeaderValidator", "addresses_in", "mail_form", "recipients"]
