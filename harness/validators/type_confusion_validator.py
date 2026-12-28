"""A JSON value of the wrong type, and a server that trusts it (CWE-1287).

A check written for a string may let an array, an object, `true` or `0` through: the comparison
that refuses "42" does not refuse ["42"], and the lookup behind it finds object 42 all the same.
One JSON field at a time is sent as another type: a string as an array holding it, as an
object, as `true` and as `0`; a number as a string. It runs on reads (GET, HEAD, and a POST its
capture shows to be a search, probe_inputs.not_a_search) and on the declared login of an
identity the run owns.

Confirmed only when the odd type gets something the right type is refused:
  record   an object `authz.owners` or the ownership ledger gives to somebody else (or an answer
           another identity of the run was served) comes back for the odd type, and not for the same
           value in its right type, nor with the field left out;
  check    a wrong value of the right type is refused (401, 403, or a failure answer), so is
           the request without the field, and the odd type, which does not hold the right value,
           gets what the captured value gets;
  login    the owned identity's wrong password is refused, and an odd type in its place, which does
           not hold the password, logs in as the right one does, and the session it gets is shown to
           be that account's and not a guest's (session_owner.py); without a way to tell, a lead.
The text an application might make of the odd value ("true", "0") is a control too: a search
that merely finds more for it is no confusion. A changed page, a server error or a type error
is a lead at most.

A password, code or token field is only touched on a request of an identity the run owns; a
field that names an account only ever takes the id of another identity of the run.
"""
from __future__ import annotations

import json
import re
import secrets
from collections.abc import Awaitable, Callable
from typing import Any

from harness.access_shown import access_shown, refusal
from harness.models import Finding, HttpExchange
from harness.run_context_requests import TypedRequest
from . import effects as fx
from .base import ValidationResult
from .foreign_records import Records, Wanted, refused, succeeded
from .injection_targets import protected_fields
from .owned_login import OwnedLogin, owned_login_for
from .probe_inputs import (
    LEAST_REPEATS, REMOVED, JsonField, captured_types, input_key, json_fields, json_object, may_ask, not_a_search,
    write_refusal, writes_left)
from .probe_leg import ProbeLeg, Sender, Stopped, Tried
from .query_injection_grammar import no_match_value
from .session_owner import MISSING, SessionOwner
from .readiness import Refusal

LEG = "type_confusion"
FINDING_CLASS = "type_confusion"
CWE = "CWE-1287"
MAX_FIELDS = 5
# One login verdict: right, wrong, four odd types with a right login between them, then six of each
# side, then the right login again: 20 at most, and with four of each side 16.
LEAST_LOGINS, LOGIN_REPEATS = 16, 6
_SECRET = re.compile(r"passw|passphrase|pwd|^pass$|(?:^|_)pin$|secret|token|otp|totp|mfa|credential|api_?key", re.I)
_TYPE_ERROR = re.compile(r"typeerror|is not a function|cannot (?:read|convert|unmarshal|deserialize)|must be a string|"
                         r"unhashable|expected (?:a )?(?:string|str|number|int)|castfromstring|classcast", re.I)


def odd_forms(value: Any, name: str) -> list[tuple[str, Any, tuple]]:
    """(what it is called, the value, the same in the right type) for each other type of
    `value`. The last is what an application makes of it that turns everything into text, and
    for 0 also the text that counts as nothing: a filter left out for both is no confusion."""
    if isinstance(value, str):
        return [("an array holding it", [value], (value,)), ("an object", {name: 1}, ("[object Object]",)),
                ("true", True, ("true",)), ("0", 0, ("0", ""))]
    return [("a string", str(value), (value,))]


def fields_of(exchange: HttpExchange) -> list[JsonField]:
    return [f for f in json_fields(exchange) if f.name.lower() not in ("page", "limit", "size", "offset", "sort")]


class _Hit:
    """An odd value that got something, and the requests that must not."""

    def __init__(self, what: str, odd: Any, holds: Callable[[Any], bool], answer: Any,
                 controls: list[tuple[Any, Callable[[Any], bool], Any]], got: str, *, own_only: bool = False):
        self.own_only = own_only        # a check passed, nobody else's data shown
        self.what, self.odd, self.holds, self.answer, self.controls, self.got = what, odd, holds, answer, controls, got


class _FieldCase:
    """One JSON field of one captured read."""

    def __init__(self, sender: Sender, field: JsonField, records: Records, run, tried: Tried):
        self.sender, self.field, self.records, self.run, self.tried = sender, field, records, run, tried
        self.base: Any = None
        self.secret = bool(_SECRET.search(field.name))
        self.names_account = not self.secret and bool(protected_fields([field.name]))

    async def ask(self, value: Any) -> Any:
        return await self.sender.send(*self.field.put(self.sender.exchange, value))

    async def find(self) -> _Hit | None:
        self.base = await self.ask(self.field.value)
        if why := refusal(self.base.status, self.base.body or ""):
            self.tried.verdict, self.tried.reason = "unavailable", f"the captured request is itself refused: {why}"
            return None
        self.records.learn(self.base)
        for wanted in self.records.wanted(self._value_in) if not self.secret else ():
            if self.names_account and not self.records.run_identity(wanted.account):
                continue
            if hit := await self._wanted(wanted):
                return hit
        return None if self.names_account else await self._unnamed()

    def _value_in(self, other: HttpExchange) -> Any:
        return next((f.value for f in json_fields(other) if (f.holder, f.path) == (self.field.holder, self.field.path)), None)

    async def _wanted(self, wanted: Wanted) -> _Hit | None:
        """A value the caller is refused in its right type, in every other type."""
        plain = await self.ask(wanted.value)
        if wanted.gives(plain, [self.base]):
            self.tried.notes.append(f"{wanted.value!r} is given in its right type too")
            return None
        if wanted.must_be_refused and not refused(plain, self.base):
            self.tried.notes.append(f"{wanted.value!r} is not refused in its right type")
            return None
        for what, odd, _texts in odd_forms(wanted.value, self.field.name):
            if self._by_design(odd):
                continue
            out = await self.ask(odd)
            self._note(what, out)
            if not (succeeded(out) and wanted.gives(out, [plain, self.base])):
                continue
            missing = await self.ask(REMOVED)
            if wanted.gives(missing, [plain, self.base]):
                self.tried.notes.append("the same data comes back with the field left out")
                self.tried.verdict = "lead"
                return None

            def holds(answer, plain=plain):
                return succeeded(answer) and wanted.gives(answer, [plain, self.base])

            def without(answer):
                return not wanted.gives(answer, [self.base])
            return _Hit(f"{wanted.value!r} sent as {what}", odd, holds, out,
                        [(wanted.value, without, plain), (REMOVED, without, missing)],
                        f"what the caller is refused in the right type ({wanted.why})")
        return None

    def _by_design(self, odd: Any) -> bool:
        """The application's own requests were seen to send this type here."""
        return type(odd) in captured_types(self.run, self.sender.exchange, self.field)

    async def _unnamed(self) -> _Hit | None:
        """No value of somebody else's needed: the odd types on their own."""
        name, value, records = self.field.name, self.field.value, self.records
        made_up = no_match_value(str(value), self.base.body or "")
        wrong_value = made_up if isinstance(value, str) else 9 * 10 ** 8 + secrets.randbelow(10 ** 8)
        wrong, missing = await self.ask(wrong_value), await self.ask(REMOVED)
        gate = self._denied(wrong) and refused(missing, self.base)
        known = set(records.foreign(self.base)) | set(records.foreign(wrong)) | set(records.foreign(missing))
        forms = odd_forms(wrong_value, name) + [f for f in odd_forms(value, name)[:1] if records.known]
        for what, odd, texts in forms:
            if self._by_design(odd):
                continue
            holds_right = odd == odd_forms(value, name)[0][1]
            out = await self.ask(odd)
            self._note(what, out)
            theirs = {k: v for k, v in records.foreign(out).items() if k not in known} if records.known else {}
            bypass = gate and not holds_right and self._as_granted(out, wrong, missing)
            if not theirs and not bypass:
                continue
            as_said = [(text, await self.ask(text)) for text in texts]
            if theirs and not any(set(records.foreign(said)) & set(theirs) for _, said in as_said):
                ids = frozenset(theirs)

                def holds(answer, ids=ids):
                    return bool(set(records.foreign(answer)) & ids)

                def without(answer, holds=holds):
                    return not holds(answer)
                owners = ", ".join(f"{k} of {v}" for k, v in sorted(theirs.items())[:3])
                return _Hit(f"the field sent as {what}", odd, holds, out,
                            [*((text, without, said) for text, said in as_said), (wrong_value, without, wrong),
                             (REMOVED, without, missing)],
                            f"records of somebody else the captured request does not get ({owners})")
            if bypass and all(refused(said, self.base) for _, said in as_said):
                return _Hit(f"the field sent as {what}", odd, lambda a: self._as_granted(a, wrong, missing), out,
                            [*((text, self._denied_or_refused, said) for text, said in as_said),
                             (wrong_value, self._denied, wrong),
                             (REMOVED, self._denied_or_refused, missing)],
                            "what only the right value gets; a wrong value of the right type is refused", own_only=True)
        return None

    def _denied(self, out: Any) -> bool:
        """The application's check turned the value down; an address it cannot find is no check."""
        return refused(out, self.base) and (out.status in (401, 403) or succeeded(out))

    def _denied_or_refused(self, out: Any) -> bool:
        return refused(out, self.base)

    def _as_granted(self, out: Any, *refusals: Any) -> bool:
        return succeeded(out) and bool(access_shown((out.status, out.body or ""), (self.base.status, self.base.body or ""),
                                                    [(r.status, r.body or "") for r in refusals]))

    def _note(self, what: str, out: Any) -> None:
        """What an odd type changed: a lead at most."""
        error = _TYPE_ERROR.search(out.body or "")
        if out.status >= 500 or (error and not _TYPE_ERROR.search(self.base.body or "")):
            self.tried.verdict = "lead"
            self.tried.notes.append(f"{what}: HTTP {out.status}" + (f", {error.group(0)!r}" if error else ""))


class TypeConfusionValidator(ProbeLeg):
    name = LEG
    mechanism_class = finding_class = FINDING_CLASS
    cwe = CWE
    finding_classes = {FINDING_CLASS, "type confusion", "type juggling", "type_juggling", "json type confusion"}
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS})
    mechanism_version = "1"
    least_writes = 4 + 2 * LEAST_REPEATS

    @classmethod
    def readiness(cls, q):
        q.mechanism = "type_confusion.one_field"
        if q.run_context is not None and _login_of(q.run_context, q.exchange) is not None:
            return None if q.writes_allowed else Refusal("policy_denied", "mutating_policy_denied",
                                                         "a login needs explicit mutating replay permission")
        if why := not_a_search(q.exchange):
            return Refusal("unsupported", "unsupported_boundary", f"one JSON field of a read is changed: {why}")
        if not fields_of(q.exchange):
            return Refusal("needs_prerequisite", "missing_parameter", "a captured JSON field is required")
        if q.method not in ("GET", "HEAD") and q.writes_refused_by_run:
            return Refusal("policy_denied", "mutating_policy_denied",
                           "a POST search needs explicit mutating replay permission")
        return None

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        run = self.run_context
        login = _login_of(run, exchange)
        if login is not None:
            return await self._login(finding, exchange, login)
        why = not_a_search(exchange)
        fields = fields_of(exchange)
        if why or not fields:
            return self._skip(why or "the captured request has no JSON field")
        if held := self._held_back(finding, exchange):
            return held
        fields.sort(key=lambda f: not re.search(r"id$|_id|code|pin|pass", f.name, re.I))
        named = [f for f in fields if (finding.parameter_name or "") in (f.name, f.label)]
        fields = named + [f for f in fields if f not in named]
        tried: list[Tried] = []
        left_out = ""
        for field in fields[:MAX_FIELDS]:
            if not may_ask(run, LEG, input_key(exchange, field.location, field.label)):
                left_out = "this run's 20 inputs are used up"
                break
            tried.append(await self._field(finding, exchange, field))
            if tried[-1].verdict == "confirmed":
                break
        if not left_out and len(fields) > MAX_FIELDS:
            left_out = f"{len(fields) - MAX_FIELDS} more fields not tried"
        return self._judged(exchange, tried, left_out)

    async def _field(self, finding: Finding, exchange: HttpExchange, field: JsonField) -> Tried:
        run, tried = self.run_context, Tried(field.location, field.label)
        records = Records(run, self.ownership, exchange, field.name, field.value)
        sender = self._sender(finding, exchange)
        case = _FieldCase(sender, field, records, run, tried)
        if case.secret and not records.is_run_identity:
            tried.verdict, tried.reason = "unavailable", "a secret of an account the run does not own is not touched"
            return tried
        if sender.method not in ("GET", "HEAD"):
            left = writes_left(run, LEG, sender.case_ref)[0]
            sender.cap = min(sender.cap, left - 2 * LEAST_REPEATS)
        try:
            hit = await case.find()
            if hit is not None:
                await self._prove(sender, case, hit)
            elif not tried.reason:
                tried.reason = "; ".join(dict.fromkeys(tried.notes)) or "no odd type got more than the right one"
        except Stopped as stop:
            tried.verdict = "incomplete"
            tried.reason, tried.guardrail = stop.reason, stop.guardrail
        tried.sent = sender.sent
        return tried

    async def _prove(self, sender: Sender, case: _FieldCase, hit: _Hit) -> None:
        tried, repeats = case.tried, self._repeats(sender)
        if not repeats:
            tried.verdict, tried.reason = "incomplete", "an odd type got more, but the write ceiling has no room for the closing proof"
            return

        def turn(value: Any, holds: Callable[[Any], bool]) -> Callable[[], Awaitable[bool]]:
            async def go() -> bool:
                return holds(await case.ask(value))
            return go
        if not await sender.close(turn(hit.odd, hit.holds), [turn(v, ok) for v, ok, _ in hit.controls], repeats):
            tried.verdict, tried.reason = "incomplete", "the answers did not follow the type when both sides were sent again"
            return
        tried.verdict = "confirmed"
        tried.facts["closing_repeats"] = repeats
        what = f"the {tried.location} field {tried.name!r}"
        shown = re.sub(r"^.* sent as ", "sent as ", hit.what)
        tried.proof = {
            "summary": f"Type confusion: {what} {shown} gets {hit.got}",
            "evidence": f"{what} {shown}: HTTP {hit.answer.status}, {hit.got}. The same value in its right type, and the "
                        f"request without the field, did not get it. {repeats} times each way in a random order, "
                        f"every answer followed the type. {CWE}."
                        + (" The caller's own right value was known to the run; no data of somebody else came back."
                           if hit.own_only else ""),
            "severity_cap": "medium" if hit.own_only else "",
            "baseline": case.base, "attack": hit.answer, "controls": [c for _, _, c in hit.controls][:2]}

    # -- the login of an identity the run owns --------------------------------------------------
    async def _login(self, finding: Finding, exchange: HttpExchange, login: OwnedLogin) -> ValidationResult:
        run = self.run_context
        if held := self._held_back(finding, exchange):
            return held
        why, guardrail = write_refusal(run, "POST", LEG, finding.finding_id or "", LEAST_LOGINS)
        if why:
            return self._skip(why, guardrail)
        tried = Tried("body", login.pass_key)
        if not may_ask(run, LEG, input_key(exchange, "body", login.pass_key)):
            tried.verdict, tried.reason = "unavailable", "this run's 20 inputs are used up"
            return self._judged(exchange, [tried])
        sender = Sender(run, LEG, exchange, finding.finding_id or "", cap=writes_left(run, LEG, finding.finding_id or "")[0])
        case = _LoginCase(sender, login, tried)
        try:
            await case.run()
        except Stopped as stop:
            if tried.verdict != "confirmed":
                tried.verdict, tried.reason, tried.guardrail = "incomplete", stop.reason, stop.guardrail
        tried.sent = sender.sent
        return self._judged(exchange, [tried])


def _login_of(run, exchange: HttpExchange) -> OwnedLogin | None:
    """The declared login of a run identity this capture is, when it is a JSON one."""
    login = owned_login_for(run, exchange) if (exchange.method or "GET").upper() == "POST" else None
    return login if login is not None and login.kind == "json" and login.method == "POST" else None


class _LoginCase:
    def __init__(self, sender: Sender, login: OwnedLogin, tried: Tried):
        self.sender, self.login, self.tried = sender, login, tried
        self.right: Any = None
        self.owner = SessionOwner(sender, login)
        self.last: dict | None = None       # the credential of the latest login

    async def attempt(self, password: Any) -> Any:
        login = self.login
        body = json.dumps({**login.fields, login.pass_key: password})
        out = await self.sender.request(TypedRequest("POST", login.url, headers={"Content-Type": login.content_type},
                                                     body=body, answer_note=_login_note))
        self.last = login.credential_headers(out.status, out.body, out.headers)
        return out

    def logs_in(self, out: Any) -> bool:
        """The answer hands out a session as the right password's does, for the same account."""
        if self.login.credential_headers(out.status, out.body, out.headers) is None:
            return False
        if refusal(out.status, out.body or "", self.right.body or ""):
            return False
        return _login_shape(out.body) == _login_shape(self.right.body)

    async def run(self) -> None:
        login, tried = self.login, self.tried
        self.right = await self.attempt(login.password)
        if not self.logs_in(self.right):
            tried.verdict, tried.reason = "unavailable", "the declared login does not log in"
            return
        await self.owner.learn(self.last or {})
        wrong_password = "hx-" + secrets.token_hex(6)
        wrong = await self.attempt(wrong_password)
        if self.logs_in(wrong):
            tried.verdict, tried.reason = "unavailable", "a wrong password cannot be told from the right one here"
            return
        forms = [(what, odd) for what, odd, texts in odd_forms(wrong_password, login.pass_key)
                 if login.password not in texts]
        found = None
        for at, (what, odd) in enumerate(forms):
            if at == 2:         # a right login in between, so that failures do not pile up
                await self.attempt(login.password)
            out = await self.attempt(odd)
            if self.logs_in(out):
                whose = await self.owner.same(self.last or {})
                if odd == 0 and odd is not True and odd is not False and self.logs_in(await self.attempt("")):
                    tried.verdict = "lead"
                    tried.notes.append("an empty password logs in too, so the type does not matter")
                    break
                if whose is None:
                    tried.verdict = "lead"
                    tried.notes.append(f"{what} gets a session, but {MISSING}")
                    break
                if whose:
                    found = what, odd, out
                    break
                tried.notes.append(f"{what} gets a session, but not this account's (a guest's, for example)")
            if out.status >= 500:
                tried.verdict = "lead"
                tried.notes.append(f"{what}: HTTP {out.status}")
        if found is not None:
            await self._prove(found, wrong_password, wrong)
        self.sender.cap = self.sender.sent + 1
        if not self.logs_in(await self.attempt(login.password)):
            tried.notes.append("LEFT CHANGED: the declared login no longer logs in; the account may be locked")
            if tried.verdict == "confirmed":
                tried.proof["evidence"] += f" {tried.notes[-1]}."
        if not tried.reason:
            tried.reason = "; ".join(tried.notes) or "no odd type logs in" if tried.verdict != "confirmed" else ""

    async def _prove(self, found: tuple[str, Any, Any], wrong_password: str, wrong: Any) -> None:
        what, odd, out = found
        repeats = min(LOGIN_REPEATS, (self.sender.cap - self.sender.sent - 1) // 2)
        if repeats < LEAST_REPEATS:
            self.tried.verdict, self.tried.reason = "incomplete", "the write ceiling has no room for the closing proof"
            return

        got: list[dict] = []

        async def attack() -> bool:
            answer = await self.attempt(odd)
            got.append(self.last or {})
            return self.logs_in(answer)

        async def control() -> bool:
            return not self.logs_in(await self.attempt(wrong_password))
        if not await self.sender.close(attack, [control], repeats):
            self.tried.verdict = "incomplete"
            self.tried.reason = "the answers did not follow the type when both sides were sent again"
            return
        if await self.owner.same(got[-1]) is not True:
            self.tried.verdict, self.tried.reason = "incomplete", "the last session it got was not shown to be this account's"
            return
        self.tried.verdict = "confirmed"
        self.tried.facts |= {"closing_repeats": repeats, "reads": self.sender.reads}
        how = "names the same account" if self.owner.subject else "is shown what the right login's is, and a visitor is not"
        self.tried.proof = {
            "summary": f"Type confusion: the login of {self.login.label} accepts its password field sent as {what}, "
                       "without the password",
            "evidence": f"The declared password logs in and a wrong one is refused (HTTP {wrong.status}). The field sent as "
                        f"{what}, which does not hold the password, logs in like the right one (HTTP {out.status}), and its session {how}; "
                        f"{repeats} times each way in a random order. {CWE}.",
            "baseline": self.right, "attack": out, "controls": [wrong]}


def _login_note(status: int, body: str) -> str:
    """What evidence keeps of a login's answer: never the token."""
    doc = json_object(body)
    return f"HTTP {status}; " + (f"fields {', '.join(sorted(map(str, doc)))}" if doc is not None else f"{len(body)} characters")


def _login_shape(body: str | None) -> Any:
    """What stays the same between two logins of one account: the keys, and every short text."""
    doc = json_object(body)

    def shape(value: Any, key: str = "") -> Any:
        if isinstance(value, dict):
            return {k: shape(v, k) for k, v in value.items()}
        if isinstance(value, list):
            return [shape(v) for v in value]
        if isinstance(value, bool) or value is None or (isinstance(value, int) and re.search(r"id$", key, re.I)):
            return value
        if isinstance(value, str) and len(value) < 16 and not re.search(r"\d\d:\d\d", value):
            return value
        return type(value).__name__
    return shape(doc) if doc is not None else None


__all__ = ["CWE", "FINDING_CLASS", "LEG", "TypeConfusionValidator", "odd_forms"]
