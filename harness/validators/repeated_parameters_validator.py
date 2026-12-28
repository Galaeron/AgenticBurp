"""One name sent twice, and two layers that read different values of it (CWE-235, WSTG-INJT-04).

A gateway or a filter checks the first `id`, the code behind it uses the last: `id=<own>&id=<other>`
then gives what `id=<other>` alone is refused. One input at a time, on reads (GET, HEAD, and a
POST its capture shows to be a search):

  learn     the captured value beside one that matches nothing, in both orders: which one the
            application uses, or that it joins or refuses them. This is no finding; it is in the
            result (`inputs[].reads`) for other checks.
  ask       a value the caller may not have (foreign_records.Wanted) alone, then beside the
            captured one: twice in either order, as `name[]`, joined by a comma, and once in the
            query and once in the body, either way round.

Confirmed only when the wanted value alone does not give its data and a pair does, again and
again in a secret random order. A name the run knows no refused value for is learned and
not tested, and the result says so.
"""
from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit

from harness.access_shown import mask_volatile, refusal
from harness.models import Finding, HttpExchange
from . import effects as fx
from .base import ValidationResult
from .foreign_records import Records, Wanted, answer_records, refused, succeeded
from .injection_targets import protected_fields
from .probe_inputs import LEAST_REPEATS, input_key, json_object, may_ask, not_a_search, with_query, writes_left
from .probe_leg import ProbeLeg, Sender, Stopped, Tried
from .query_injection_grammar import identities, no_match_value
from .readiness import Refusal

LEG = "repeated_parameters"
FINDING_CLASS = "repeated_parameter"
CWE = "CWE-235"
MAX_NAMES = 5
_FORM = "application/x-www-form-urlencoded"
# (the captured value first, the captured value last) -> what the application does with a pair.
_READS = {("own", "none"): "the first", ("none", "own"): "the last", ("own", "own"): "any that matches",
          ("none", "none"): "both together", ("joined", "joined"): "both, joined by a comma",
          ("refused", "refused"): "refuses a repeated name"}
_PAGING = frozenset("page per_page limit offset size sort order cursor".split())


@dataclass(frozen=True)
class Input:
    location: str           # query | body
    name: str
    value: str


@dataclass(frozen=True)
class Form:
    """One way to send two values: (url, body, content type "" for the captured one)."""
    label: str
    url: str
    body: str
    content_type: str = ""


def _pairs(exchange: HttpExchange, location: str) -> list[tuple[str, str]]:
    text = urlsplit(exchange.url).query if location == "query" else exchange.request_body or ""
    return parse_qsl(text, keep_blank_values=True)


def inputs_of(exchange: HttpExchange) -> list[Input]:
    """The parameters sent once: the query's, a form body's and a JSON body's own fields."""
    query = _pairs(exchange, "query")
    found = [Input("query", k, v) for k, v in query]
    doc = json_object(exchange.request_body)
    if doc is not None:
        body = [(k, str(v)) for k, v in doc.items() if isinstance(v, (str, int)) and not isinstance(v, bool)]
    else:
        body = _pairs(exchange, "body") if "=" in (exchange.request_body or "") else []
    found += [Input("body", k, v) for k, v in body]
    names = [i.name for i in found]
    return [i for i in found if names.count(i.name) == 1 and i.value.strip() and i.name.lower() not in _PAGING
            and "[" not in i.name]


def _replaced(pairs: list[tuple[str, str]], name: str, new: list[tuple[str, str]]) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for k, v in pairs:
        out += new if k == name else [(k, v)]
    return out


def _alone(exchange: HttpExchange, item: Input, value: str) -> Form:
    """The captured request with this one value."""
    doc = json_object(exchange.request_body)
    if item.location == "query":
        return Form("alone", with_query(exchange.url, _replaced(_pairs(exchange, "query"), item.name, [(item.name, value)])),
                    exchange.request_body or "")
    if doc is not None:
        typed: Any = int(value) if isinstance(doc[item.name], int) and value.lstrip("-").isdigit() else value
        return Form("alone", exchange.url, json.dumps({**doc, item.name: typed}))
    return Form("alone", exchange.url, urlencode(_replaced(_pairs(exchange, "body"), item.name, [(item.name, value)])))


def twice(exchange: HttpExchange, item: Input, first: str, second: str) -> Form | None:
    """The name twice in its own place; None in a JSON body, which holds a name once."""
    name, pairs = item.name, [(item.name, first), (item.name, second)]
    if item.location == "query":
        return Form(f"{name}={first}&{name}={second}",
                    with_query(exchange.url, _replaced(_pairs(exchange, "query"), name, pairs)), exchange.request_body or "")
    if json_object(exchange.request_body) is not None:
        return None
    return Form(f"{name}={first}&{name}={second} in the body", exchange.url,
                urlencode(_replaced(_pairs(exchange, "body"), name, pairs)))


def forms(exchange: HttpExchange, item: Input, own: str, other: str) -> list[Form]:
    """Every way this check sends the two values."""
    found = [f for f in (twice(exchange, item, own, other), twice(exchange, item, other, own)) if f is not None]
    in_query = item.location == "query"
    pairs = _pairs(exchange, item.location) if in_query or found else []

    def place(new: list[tuple[str, str]]) -> tuple[str, str]:
        changed = _replaced(pairs, item.name, new)
        return ((with_query(exchange.url, changed), exchange.request_body or "") if in_query
                else (exchange.url, urlencode(changed)))
    if pairs:
        found.append(Form(f"{item.name}[]={own}&{item.name}[]={other}",
                          *place([(f"{item.name}[]", own), (f"{item.name}[]", other)])))
        found.append(Form(f"{item.name}={own},{other}", *place([(item.name, f"{own},{other}")])))
    return found + _both_places(exchange, item, own, other)


def _both_places(exchange: HttpExchange, item: Input, own: str, other: str) -> list[Form]:
    """One value in the query and the other in the body, either way round."""
    out, doc = [], json_object(exchange.request_body)
    query = [(k, v) for k, v in _pairs(exchange, "query") if k != item.name]
    for in_query, in_body in ((own, other), (other, own)):
        url = with_query(exchange.url, [*query, (item.name, in_query)])
        label = f"{item.name}={in_query} in the query, {in_body} in the body"
        if doc is not None:
            typed: Any = int(in_body) if in_body.isdigit() and isinstance(doc.get(item.name, 0), int) else in_body
            out.append(Form(label, url, json.dumps({**doc, item.name: typed})))
        else:
            rest = [(k, v) for k, v in _pairs(exchange, "body") if k != item.name] if exchange.request_body else []
            out.append(Form(label, url, urlencode([*rest, (item.name, in_body)]), _FORM))
    return out


class _InputCase:
    def __init__(self, sender: Sender, item: Input, records: Records, tried: Tried):
        self.sender, self.item, self.records, self.tried = sender, item, records, tried
        self.base: Any = None

    async def ask(self, form: Form) -> Any:
        return await self.sender.send(form.url, form.body, form.content_type)

    def _value_in(self, other: HttpExchange) -> str | None:
        return next((v for k, v in ((i.name, i.value) for i in inputs_of(other) if i.location == self.item.location)
                     if k == self.item.name), None)

    async def find(self) -> tuple[Wanted, Form, Any, Any] | None:
        """(the wanted value, the pair, its answer, the answer to the value alone)."""
        exchange, item, tried = self.sender.exchange, self.item, self.tried
        self.base = await self.ask(_alone(exchange, item, item.value))
        if why := refusal(self.base.status, self.base.body or ""):
            tried.verdict, tried.reason = "unavailable", f"the captured request is itself refused: {why}"
            return None
        self.records.learn(self.base)
        await self._learn()
        account_name = bool(protected_fields([item.name]))
        wanted = [w for w in self.records.wanted(self._value_in)
                  if not account_name or self.records.run_identity(w.account)]
        if not wanted:
            tried.verdict = "unavailable"
            tried.reason = "the run knows no value of this input the caller is refused (authz.owners, another identity)"
            return None
        for want in wanted:
            alone = await self.ask(_alone(exchange, item, str(want.value)))
            if want.gives(alone, [self.base]):
                tried.notes.append(f"{want.value!r} is given on its own")
                continue
            if want.must_be_refused and not refused(alone, self.base):
                tried.notes.append(f"{want.value!r} alone is not refused")
                continue
            for form in forms(exchange, item, item.value, str(want.value)):
                out = await self.ask(form)
                if succeeded(out) and want.gives(out, [alone, self.base]):
                    return want, form, out, alone
        return None

    async def _learn(self) -> None:
        """Which of two values the application uses, from a harmless pair."""
        exchange, item = self.sender.exchange, self.item
        miss = no_match_value(item.value, self.base.body or "")
        if twice(exchange, item, item.value, miss) is None:
            return
        nothing = await self.ask(_alone(exchange, item, miss))
        if self._same(nothing, self.base):
            self.tried.facts["reads"] = "unknown: the answer does not depend on this input"
            return
        seen = []
        for first, second in ((item.value, miss), (miss, item.value)):
            form = twice(exchange, item, first, second)
            assert form is not None
            out = await self.ask(form)
            if any(f"{first}{mark}{second}" in (out.body or "") for mark in (",", ", ")):
                seen.append("joined")
            elif out.status >= 400 and out.status != nothing.status:
                seen.append("refused")
            else:
                seen.append("own" if self._same(out, self.base) else "none" if self._same(out, nothing) else "other")
        self.tried.facts["reads"] = _READS.get((seen[0], seen[1]), " / ".join(seen))

    @staticmethod
    def _same(a: Any, b: Any) -> bool:
        if a.status != b.status:
            return False
        left, right = answer_records(a.body), answer_records(b.body)
        if left or right:
            return identities(left) == identities(right)
        return mask_volatile(a.body or "") == mask_volatile(b.body or "")


class RepeatedParametersValidator(ProbeLeg):
    name = LEG
    mechanism_class = finding_class = FINDING_CLASS
    cwe = CWE
    finding_classes = {FINDING_CLASS, "repeated parameter", "repeated parameters", "http parameter pollution",
                       "http_parameter_pollution", "parameter pollution", "parameter_pollution"}
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS})
    mechanism_version = "1"
    least_writes = 6 + 2 * LEAST_REPEATS

    @classmethod
    def readiness(cls, q):
        if why := not_a_search(q.exchange):
            return Refusal("unsupported", "unsupported_boundary", f"a parameter of a read is repeated: {why}")
        if not inputs_of(q.exchange):
            return Refusal("needs_prerequisite", "missing_parameter", "a captured parameter sent once is required")
        if q.method not in ("GET", "HEAD") and q.writes_refused_by_run:
            return Refusal("policy_denied", "mutating_policy_denied",
                           "a POST search needs explicit mutating replay permission")
        q.mechanism = "repeated_parameters.checked_and_used"
        return None

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        why = not_a_search(exchange)
        found = inputs_of(exchange)
        if why or not found:
            return self._skip(why or "the captured request has no parameter that is sent once")
        if held := self._held_back(finding, exchange):
            return held
        named = (finding.parameter_name or "").strip()
        found.sort(key=lambda i: (i.name != named, not i.name.lower().endswith("id")))
        tried: list[Tried] = []
        left_out = f"{len(found) - MAX_NAMES} more parameters not tried" if len(found) > MAX_NAMES else ""
        for item in found[:MAX_NAMES]:
            if not may_ask(self.run_context, LEG, input_key(exchange, item.location, item.name)):
                left_out = "this run's 20 inputs are used up"
                break
            tried.append(await self._input(finding, exchange, item))
            if tried[-1].verdict == "confirmed":
                break
        return self._judged(exchange, tried, left_out)

    async def _input(self, finding: Finding, exchange: HttpExchange, item: Input) -> Tried:
        run, tried = self.run_context, Tried(item.location, item.name)
        sender = self._sender(finding, exchange)
        case = _InputCase(sender, item, Records(run, self.ownership, exchange, item.name, item.value), tried)
        if sender.method not in ("GET", "HEAD"):
            sender.cap = min(sender.cap, writes_left(run, LEG, sender.case_ref)[0] - 2 * LEAST_REPEATS)
        try:
            hit = await case.find()
            if hit is not None:
                await self._prove(sender, case, *hit)
            elif not tried.reason:
                tried.reason = "; ".join(tried.notes) or "no pair gives what the refused value would"
        except Stopped as stop:
            tried.verdict, tried.reason, tried.guardrail = "incomplete", stop.reason, stop.guardrail
        tried.sent = sender.sent
        return tried

    async def _prove(self, sender: Sender, case: _InputCase, want: Wanted, form: Form, out: Any, alone: Any) -> None:
        tried, item, repeats = case.tried, case.item, self._repeats(sender)
        if not repeats:
            tried.verdict, tried.reason = "incomplete", "a pair got more, but the write ceiling has no room for the closing proof"
            return

        def turn(sent: Form, wanted: bool) -> Callable[[], Awaitable[bool]]:
            async def go() -> bool:
                answer = await case.ask(sent)
                return (succeeded(answer) and want.gives(answer, [alone, case.base])) == wanted
            return go
        controls = [turn(_alone(sender.exchange, item, str(want.value)), False),
                    turn(_alone(sender.exchange, item, item.value), False)]
        if not await sender.close(turn(form, True), controls, repeats):
            tried.verdict, tried.reason = "incomplete", "the answers did not follow the pair when both sides were sent again"
            return
        tried.verdict = "confirmed"
        tried.facts |= {"closing_repeats": repeats, "form": form.label}
        tried.proof = {
            "summary": f"Repeated parameter: {item.location} parameter {item.name!r} is checked by one value and answered "
                       f"by another; {form.label} gives what {want.value!r} alone does not",
            "evidence": f"{item.name}={want.value} alone: HTTP {alone.status}, without its data ({want.why}). {form.label}: "
                        f"HTTP {out.status}, with it. {repeats} times each way in a random order, every answer was its own "
                        f"side's. With a harmless pair the application read: {tried.facts.get('reads', 'not learned')}. {CWE}.",
            "baseline": case.base, "attack": out, "controls": [alone]}


__all__ = ["CWE", "FINDING_CLASS", "LEG", "RepeatedParametersValidator", "forms", "inputs_of"]
