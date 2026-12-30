"""One request that two parsers read differently (validators.parser_disagreement, off by default; CWE-436).

The front reads the caller's own object in it and lets it through, the application reads another one:

  body   a field of a JSON object sent twice, in both orders and once with its name written with an escape;
  type   two `Content-Type` headers, in both orders, over a body that holds one value as JSON and the other as a form;
  path   an address that names the caller's own object and climbs to the other one, and the other one with a trailing dot.

Reads only: a GET with an object id in its path, and a POST its capture shows to be a search. The other object belongs to another
identity of the run, never to somebody else. That a parser picks the first or the last value is no finding.

Confirmed only when two readers are shown, one that checks and one that uses: the other value alone is refused, the form gives its data,
and the same form with the other value in both places is refused again, 8 of 8 times (5 of 5 for a POST) in a secret random order. Where
that last one is given as well, the form switches the check off whatever it names: a lead.
"""
from __future__ import annotations

import json
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from functools import partial
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from harness import global_throttle, wire_raw
from harness.access_shown import refusal
from harness.models import Finding, HttpExchange
from . import effects as fx
from .base import ValidationResult
from .foreign_records import Records, Wanted, refused, succeeded
from .probe_inputs import guessed_body, input_key, json_object, may_ask, not_a_search, writes_left
from .probe_leg import ProbeLeg, Sender, Stopped, Tried
from .random_order import out_of_step
from .readiness import Refusal

LEG = FINDING_CLASS = "parser_disagreement"
CWE = "CWE-436"
MAX_INPUTS = 3
WRITE_REPEATS = 5
# The captured request, the other value alone, seven forms, the look at the control, and the closing proof.
LEAST_WRITES = 10 + 2 * WRITE_REPEATS
JSON_TYPE, FORM_TYPE = "application/json", "application/x-www-form-urlencoded"
_VERSION = re.compile(r"v\d+(?:\.\d+)*", re.I)
_OBJECT = re.compile(r"(?=[^/]*\d)[\w-]{1,64}")
_ID_FIRST = re.compile(r"(?:id|uuid|ref|no|number)$", re.I)


@dataclass(frozen=True)
class Input:
    location: str           # body | path
    name: str               # the field, or the path with {id} in its place
    value: Any
    at: int = 0             # the segment of the path


@dataclass(frozen=True)
class Form:
    label: str
    url: str
    body: str = ""
    types: tuple[str, ...] = ()     # Content-Type headers of its own, in order
    verbatim: bool = False          # an ordinary client would rewrite the address


def _pairs(exchange: HttpExchange) -> list[tuple[str, str]]:
    return parse_qsl(exchange.request_body or "", keep_blank_values=True)


def inputs_of(exchange: HttpExchange) -> list[Input]:
    """The object ids in a GET's path, or the fields of a POST search's body, the likeliest first."""
    if (exchange.method or "GET").upper() == "GET":
        parts = (urlsplit(exchange.url).path or "/").split("/")
        found = [Input("path", "/".join([*parts[:i], "{id}", *parts[i + 1:]]), part, i) for i, part in enumerate(parts)
                 if _OBJECT.fullmatch(part) and not _VERSION.fullmatch(part)]
        return found[::-1]
    if guessed_body(exchange):
        return []
    doc = json_object(exchange.request_body)
    fields = list(doc.items()) if doc is not None else _pairs(exchange) if "=" in (exchange.request_body or "") else []
    names = [k for k, _ in fields]
    found = [Input("body", k, v) for k, v in fields if isinstance(v, (str, int)) and not isinstance(v, bool)
             and str(v).strip() and names.count(k) == 1]
    return sorted(found, key=lambda i: not _ID_FIRST.search(i.name))


def _with_path(exchange: HttpExchange, item: Input, text: str) -> str:
    parts = urlsplit(exchange.url)
    segments = (parts.path or "/").split("/")
    segments[item.at] = text
    return urlunsplit((parts.scheme, parts.netloc, "", "", "")) + "/".join(segments) + (f"?{parts.query}" if parts.query else "")


def _json_body(doc: dict, name: str, *entries: tuple[str, Any]) -> str:
    """`doc` as JSON with `entries` (a name as JSON text, its value) in the place of `name`."""
    out: list[str] = []
    for key, value in doc.items():
        out += [f"{k}: {json.dumps(v)}" for k, v in entries] if key == name else [f"{json.dumps(key)}: {json.dumps(value)}"]
    return "{" + ", ".join(out) + "}"


def escaped(name: str) -> str:
    """The name as JSON text with its first character written as an escape."""
    return f'"\\u{ord(name[0]):04x}{json.dumps(name[1:])[1:]}'


def both_kinds(fields: dict, name: str, in_json: Any, in_form: Any) -> str:
    """One body: a JSON parser finds `in_json` in the field, a form parser `in_form`."""
    pad = "zz"
    while pad in fields:
        pad += "z"
    head = json.dumps({**fields, name: in_json})[:-1].replace("&", "\\u0026")
    form = urlencode([(k, str(v)) for k, v in {**fields, name: in_form}.items() if isinstance(v, (str, int, float))])
    return f'{head}, "{pad}": "&{form}&{pad}="}}'


def alone(exchange: HttpExchange, item: Input, value: Any) -> Form:
    """The captured request with this one value."""
    if item.location == "path":
        return Form("alone", _with_path(exchange, item, str(value)))
    doc = json_object(exchange.request_body)
    return Form("alone", exchange.url, json.dumps({**doc, item.name: value}) if doc is not None
                else urlencode([(k, str(value) if k == item.name else v) for k, v in _pairs(exchange)]))


def forms(exchange: HttpExchange, item: Input, own: Any, other: Any) -> list[Form]:
    """Every way this check sends the two values."""
    if item.location == "path":
        climbs = (("..;", f"{own}/..;/{other}", False), ("a climb with an encoded slash", f"{own}/..%2f{other}", False),
                  ("a climb with two encoded slashes", f"{own}%2f..%2f{other}", False), ("a climb", f"{own}/../{other}", True),
                  ("a trailing dot", f"{other}.", False))
        return [Form(f"{label}: {text}", _with_path(exchange, item, text), verbatim=v) for label, text, v in climbs]
    doc, name = json_object(exchange.request_body), item.name
    found = []
    if doc is not None:
        plain = json.dumps(name)
        for label, entries in ((f"{name} twice in the JSON body, {own} first", ((plain, own), (plain, other))),
                               (f"{name} twice in the JSON body, {other} first", ((plain, other), (plain, own))),
                               (f"{name} twice in the JSON body, {other} last under an escaped name", ((plain, own), (escaped(name), other)))):
            found.append(Form(label, exchange.url, _json_body(doc, name, *entries)))
    fields = doc if doc is not None else dict(_pairs(exchange))
    for in_json, in_form in ((own, other), (other, own)):
        body = both_kinds(fields, name, in_json, in_form)
        for types in ((JSON_TYPE, FORM_TYPE), (FORM_TYPE, JSON_TYPE)):
            found.append(Form(f"two Content-Type headers ({' then '.join(types)}), {name} is {in_json} as JSON and {in_form} as a form",
                              exchange.url, body, types))
    return found


def control_of(exchange: HttpExchange, item: Input, own: Any, other: Any, index: int) -> Form:
    """The same form with the other value in both places; for the trailing dot, which has one, the caller's own value."""
    if forms(exchange, item, own, other)[index].label.startswith("a trailing dot"):
        return forms(exchange, item, own, own)[index]
    return forms(exchange, item, other, other)[index]


class _Case:
    def __init__(self, sender: Sender, item: Input, records: Records, tried: Tried, timeout: float) -> None:
        self.sender, self.item, self.records, self.tried, self.timeout = sender, item, records, tried, timeout
        self.base: Any = None
        self.lead = ""

    async def ask(self, form: Form) -> Any:
        if form.types or form.verbatim:
            return await self.wire(form)
        return await self.sender.send(form.url, form.body)

    async def wire(self, form: Form) -> Any:
        """The request byte for byte as written."""
        sender = self.sender
        if sender.sent >= sender.cap:
            raise Stopped(f"the limit of {sender.cap} requests for one input was reached")
        await global_throttle.acquire(sender.run)
        own = {"host", "content-length", "connection", "transfer-encoding", *(["content-type"] if form.types else [])}
        body = form.body.encode()
        headers = [(k, v) for k, v in sender.headers.items() if k.lower() not in own]
        headers += [("Content-Type", t) for t in form.types] + ([("Content-Length", str(len(body)))] if body else [])
        got = await wire_raw.send_raw_h1(sender.run, sender.method, form.url, headers=[*headers, ("Connection", "close")], body=body,
                                         capability=sender.leg, session_ref=sender.session_ref, case_ref=sender.case_ref,
                                         timeout=self.timeout)
        return sender.answered(got.outcomes[0])

    def usable(self, form: Form) -> bool:
        return not (form.types or form.verbatim) or wire_raw.real_network(self.sender.run)

    def _value_in(self, other: HttpExchange) -> Any:
        """This input of another capture; for a path, of one that differs in this segment only."""
        item, mine = self.item, urlsplit(self.sender.exchange.url)
        if item.location == "body":
            return next((i.value for i in inputs_of(other) if (i.location, i.name) == ("body", item.name)), None)
        at = urlsplit(other.url)
        if (other.method or "GET").upper() != "GET" or (at.scheme, at.netloc, at.query) != (mine.scheme, mine.netloc, mine.query):
            return None
        return next((i.value for i in inputs_of(other) if (i.name, i.at) == (item.name, item.at)), None)

    def wanted(self) -> list[Wanted]:
        return self.records.wanted(self._value_in, run_accounts=True)

    async def run(self, repeats: Callable[[], int]) -> None:
        exchange, item, tried = self.sender.exchange, self.item, self.tried
        self.records.in_path = item.location == "path"
        self.records.learn(_Captured(exchange.response_body or ""))
        wanted = self.wanted()
        if not wanted:
            tried.verdict, tried.reason = "unavailable", "the run knows no object of another identity of its own for this input"
            return
        self.base = await self.ask(alone(exchange, item, item.value))
        if why := refusal(self.base.status, self.base.body or ""):
            tried.verdict, tried.reason = "unavailable", f"the captured request is itself refused: {why}"
            return
        self.records.learn(self.base)
        for want in wanted if self.sender.method == "GET" else wanted[:1]:
            by_itself = await self.ask(alone(exchange, item, want.value))
            if want.gives(by_itself, [self.base]):
                tried.notes.append(f"{want.value!r} is given on its own")
                continue
            if want.must_be_refused and not refused(by_itself, self.base):
                tried.notes.append(f"{want.value!r} alone is not refused")
                continue
            if await self._try(want, by_itself, repeats):
                return
        if self.lead:
            tried.verdict, tried.reason = "lead", self.lead
        else:
            tried.reason = "; ".join(tried.notes) or "no form gives what the other value alone is refused"

    async def _try(self, want: Wanted, by_itself: Any, repeats: Callable[[], int]) -> bool:
        """Every form with this value; True when nothing more is to be asked."""
        exchange, item, tried = self.sender.exchange, self.item, self.tried
        given = partial(self._given, want, by_itself)
        for index, form in enumerate(forms(exchange, item, item.value, want.value)):
            if not self.usable(form):
                tried.notes.append("the forms an ordinary client cannot send were left out")
                continue
            out = await self.ask(form)
            if not given(out):
                continue
            control = control_of(exchange, item, item.value, want.value, index)
            checked = await self.ask(control)
            if given(checked):
                self.lead = self.lead or (f"{form.label} gives what {want.value!r} alone does not, and so does the same form with "
                                          f"{want.value!r} in both places: it is not checked at all")
                continue
            await self._prove(want, form, control, (by_itself, out, checked), repeats())
            return True
        return False

    def _given(self, want: Wanted, by_itself: Any, out: Any) -> bool:
        return succeeded(out) and want.gives(out, [by_itself, self.base])

    async def _prove(self, want: Wanted, form: Form, control: Form, seen: tuple[Any, Any, Any], repeats: int) -> None:
        tried, item, (by_itself, out, checked) = self.tried, self.item, seen
        if not repeats:
            tried.verdict, tried.reason = "incomplete", "a form got more, but the write ceiling has no room for the closing proof"
            return

        def turn(sent: Form, wanted: bool) -> Callable[[], Awaitable[bool]]:
            async def go() -> bool:
                return self._given(want, by_itself, await self.ask(sent)) == wanted
            return go
        controls = [turn(control, False), turn(alone(self.sender.exchange, item, want.value), False)]
        if not await self.sender.close(turn(form, True), controls, repeats, out_of_step(repeats)):
            tried.verdict, tried.reason = "incomplete", "the answers did not follow the form when both sides were sent again"
            return
        tried.verdict = "confirmed"
        tried.facts |= {"closing_repeats": repeats, "form": form.label}
        tried.proof = {
            "summary": f"Two parsers read one request differently: {form.label} gives what {want.value!r} alone does not",
            "evidence": f"{want.value!r} alone: HTTP {by_itself.status}, without its data ({want.why}, another identity of this run). "
                        f"{form.label}: HTTP {out.status}, with it. The control ({control.label}): HTTP {checked.status}, without it. "
                        f"So one reader checks and another one uses the request. {repeats} times each way in a random order, every "
                        f"answer was its own side's. {CWE}.",
            "baseline": self.base, "attack": out, "controls": [by_itself, checked]}


@dataclass(frozen=True)
class _Captured:
    """The answer a capture holds, for Records.learn."""
    body: str


class ParserDisagreementValidator(ProbeLeg):
    name = LEG
    mechanism_class = finding_class = FINDING_CLASS
    cwe = CWE
    finding_classes = {FINDING_CLASS, "parser disagreement", "interpretation conflict"}
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS})
    mechanism_version = "1"
    least_writes = LEAST_WRITES

    def __init__(self, *, timeout: float = 10.0, **kw: Any) -> None:
        super().__init__(**kw)
        self.timeout = float(timeout)

    @classmethod
    def readiness(cls, q: Any) -> Any:
        if q.method not in ("GET", "POST"):
            return Refusal("unsupported", "unsupported_method", "only a GET and a POST search are asked")
        if why := not_a_search(q.exchange):
            return Refusal("unsupported", "unsupported_boundary", f"only a read is asked: {why}")
        if not inputs_of(q.exchange):
            return Refusal("needs_prerequisite", "missing_parameter", "an object id in the path or a field in the body is required")
        if q.method == "POST" and q.writes_refused_by_run:
            return Refusal("policy_denied", "mutating_policy_denied", "a POST search needs explicit mutating replay permission")
        q.mechanism = "parser_disagreement.checked_and_used"
        return None

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        from harness.crawler import _DESTRUCTIVE_NAVIGATION
        method = (exchange.method or "GET").upper()
        why = "only a GET and a POST search are asked" if method not in ("GET", "POST") else not_a_search(exchange)
        found = [] if why else inputs_of(exchange)
        if not found:
            return self._skip(why or "the captured request has no object id in its path and no field in its body")
        if _DESTRUCTIVE_NAVIGATION.search(urlsplit(exchange.url).path):
            return self._skip("the path reads like a state change; a request that gets through would carry it out")
        if held := self._held_back(finding, exchange):
            return held
        tried: list[Tried] = []
        left_out = f"{len(found) - MAX_INPUTS} more inputs not tried" if len(found) > MAX_INPUTS else ""
        for item in found[:MAX_INPUTS]:
            if not may_ask(self.run_context, LEG, input_key(exchange, item.location, item.name)):
                left_out = "this run's 20 inputs are used up"
                break
            tried.append(await self._input(finding, exchange, item))
            if tried[-1].verdict == "confirmed":
                break
        return self._judged(exchange, tried, left_out)

    def _repeats(self, sender: Sender) -> int:
        repeats = super()._repeats(sender)
        return repeats if repeats >= WRITE_REPEATS else 0

    async def _input(self, finding: Finding, exchange: HttpExchange, item: Input) -> Tried:
        tried, sender = Tried(item.location, item.name), self._sender(finding, exchange)
        case = _Case(sender, item, Records(self.run_context, self.ownership, exchange, "id" if item.location == "path" else item.name,
                                           item.value), tried, self.timeout)
        if sender.method != "GET":
            sender.cap = min(sender.cap, writes_left(self.run_context, LEG, sender.case_ref)[0] - 2 * WRITE_REPEATS)
        try:
            await case.run(partial(self._repeats, sender))
        except Stopped as stop:
            tried.verdict, tried.reason, tried.guardrail = "incomplete", stop.reason, stop.guardrail
            if case.lead:
                tried.verdict, tried.reason = "lead", f"{case.lead}; then {stop.reason}"
        tried.sent = sender.sent
        return tried


__all__ = ["CWE", "FINDING_CLASS", "LEAST_WRITES", "LEG", "Form", "Input", "ParserDisagreementValidator", "alone", "both_kinds",
           "control_of", "forms", "inputs_of"]
