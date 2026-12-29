"""Proof by delay for the checks that own an injection class: inband_injection (SQL),
nosql and command_injection, after their other ways of proving found nothing.

`TimingProof.run` asks one input at a time to wait, with the fixed statements below, and
hands the measured times to the one judge (harness/timing_proof.py). Off unless
`validators.timing_proof.enabled`.

The statements only wait. They read no table, compute nothing, are one expression inside
the query or command that is already there (no stacked statement) and take no text from a
model. Each has a zero-delay twin of the same length, and carries a random word so that no
cache answers for it. A SQL wait sits in a subquery that runs once, not once per row; the
JavaScript one marks a random name so that a query evaluates it once.

What a delay costs the target: one worker or database connection for that long. So:
one input at a time, one request in flight to the origin while its case runs
(harness/origin_quiet.py), at most `max_inputs` inputs in a run, and the first 5xx, 429,
refusal or lost connection ends the input. The one exception: a quick 500 to the first request of
a statement (a database error the page shows as one) moves on to the next, three times at most.

Not covered: Microsoft SQL Server (its WAITFOR is a statement of its own), SQLite (it has no
wait, only heavy work), Windows command shells, PUT, PATCH and DELETE.
"""
from __future__ import annotations

import json
import secrets
import string
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from harness import global_throttle, guardrails, origin_quiet, scope_lock, timing_proof
from harness.control_outcome import PARTIAL_COVERAGE
from harness.models import Finding, HttpExchange
from harness.safety_gate import ActionRiskTier
from .base import ValidationResult
from .injection_targets import replay_headers

__all__ = ["COMMAND", "NOSQL", "OFF", "Point", "SQL", "TimingProof", "TimingSettings", "statements"]

SQL, NOSQL, COMMAND = "sql", "nosql", "command"
MAX_DELAY_SECONDS = 10          # whatever the setting says
# How long a case may wait for the origin to fall idle before it gives up.
_IDLE_WAIT_SECONDS = 60.0
_READS = ("GET", "HEAD")


@dataclass(frozen=True)
class Statement:
    """`template` with {v} the captured value, {d} the delay as a subtraction the target
    must work out ("5 - 1"), {n} a random word.

    A harmless page may have a wait setting of its own and take a number out of its input for
    it. So the delay asked for never stands in the text: the first number is the same for every
    delay, and the second falls when the delay grows. The spaces keep "- 1" from reading as a
    number below zero, whose sum with the first would be the delay again."""
    label: str
    template: str
    values: str = "any"         # the captured values it is for: any, number, or text (not a number)

    def text(self, value: str, delay: int, longest: int) -> str:
        """The statement for `delay`; every delay up to `longest` gives the same length."""
        word = "".join(secrets.choice(string.ascii_lowercase) for _ in range(8))
        first = longest + (1 if longest < 9 else 10)    # keeps both numbers at one length
        out = self.template
        for name, part in (("{d}", f"{first} - {first - delay}"), ("{n}", word),
                           ("{v}", value)):             # the value last: it is not a template
            out = out.replace(name, part)
        return out


_MYSQL = "(SELECT 1 FROM (SELECT(SLEEP({d}))){n})"
_POSTGRES = "1=(SELECT 1 FROM pg_sleep({d}) {n})"
_ORACLE = "1=(SELECT DBMS_PIPE.RECEIVE_MESSAGE('{n}',{d}) FROM dual)"
_SCRIPT = "(function(){if(typeof {n}=='undefined'){{n}=1;sleep(({d})*1000)}return true})()"

_STATEMENTS = {
    SQL: tuple(Statement(f"{engine}, {shape}", template, values)
               for shape, wrap, values in (
                   ("number", "{v} AND %s", "number"),
                   ("quoted text", "{v}' AND %s AND '{n}' LIKE '{n}", "any"),
                   ("LIKE pattern", "{v}%%' AND %s AND '{n}' LIKE '{n}", "text"))
               for engine, template in ((e, wrap % w) for e, w in (
                   ("MySQL", _MYSQL), ("PostgreSQL", _POSTGRES), ("Oracle", _ORACLE)))),
    NOSQL: (Statement("JavaScript, number", "{v} && " + _SCRIPT, "number"),
            Statement("JavaScript, single-quoted text", "{v}' && " + _SCRIPT + " && '{n}'=='{n}"),
            Statement("JavaScript, double-quoted text", '{v}" && ' + _SCRIPT + ' && "{n}"=="{n}')),
    COMMAND: (Statement("command substitution", "{v}$(sleep $(({d}));: {n})"),
              Statement("command separator", "{v};sleep $(({d}));: {n}"),
              Statement("pipe", "{v}|sleep $(({d}));: {n}"),
              Statement("inside single quotes", "{v}';sleep $(({d}));: '{n}")),
}
_LANGUAGE = {SQL: "SQL", NOSQL: "NoSQL", COMMAND: "OS command"}


def statements(kind: str, value: str, in_path: bool = False) -> tuple[Statement, ...]:
    """The fixed statements for one captured value, in the order they are tried. An encoded
    percent sign in a path is ambiguous to the scope policy, so none is sent there."""
    kinds = ("any", "number" if value.isdigit() else "text")
    return tuple(s for s in _STATEMENTS[kind] if s.values in kinds
                 and not (in_path and "%" in s.template))


@dataclass(frozen=True)
class TimingSettings:
    enabled: bool = False
    max_delay_seconds: int = 4
    max_requests_per_input: int = 24
    max_inputs: int = 20

    @classmethod
    def of(cls, section: Any) -> "TimingSettings":
        """The typed `validators.timing_proof` section."""
        return cls(section.enabled is True, section.max_delay_seconds,
                   section.max_requests_per_input, section.max_inputs)


OFF = TimingSettings()


@dataclass(frozen=True)
class Point:
    """One input: `build(text)` gives the (url, body) that carries `text` in it. `tested`
    is what a verdict about it is bound to (ValidationResult.tested_parameters)."""
    where: str                  # "query parameter 'q'"
    value: str
    build: Callable[[str], tuple[str, str]]
    tested: tuple[tuple[str, str], ...] = ()
    in_path: bool = False

    def statements(self, kind: str) -> tuple[Statement, ...]:
        return statements(kind, self.value, self.in_path)


@dataclass
class _Case:
    """What one input got: the judgement, and the sends it rests on in order."""
    point: Point
    judgement: timing_proof.Judgement
    asks: list[timing_proof.Ask] = field(default_factory=list)
    outcomes: list[Any] = field(default_factory=list)
    guardrail: dict | None = None

    @property
    def verdict(self) -> str:
        return self.judgement.verdict

    @property
    def strained(self) -> bool:
        """Its last request was answered as a server under load does, or not at all: the
        other inputs of this request are left alone too."""
        last = self.outcomes[-1] if self.outcomes else None
        return last is not None and (not last.ok or last.status in (429, 502, 503, 504))


class _Stopped(Exception):
    """No more requests for this input or any other: refused, cancelled or out of budget."""

    def __init__(self, reason: str, guardrail: dict | None = None) -> None:
        super().__init__(reason)
        self.reason, self.guardrail = reason, guardrail


@dataclass
class TimingProof:
    """The proof by delay of one check's result on one captured request."""
    kind: str
    leg: str                    # the check: its gate capability and write ceiling
    finding_class: str
    settings: TimingSettings
    run: Any
    finding: Finding
    exchange: HttpExchange

    async def extend(self, result: ValidationResult, points: Sequence[Point],
                     impact_facts: dict | None = None) -> ValidationResult:
        """`result`, a check's own negative, with what a proof by delay adds: a
        confirmation, or a sentence. An input that stayed undecided makes the negative
        partial: it was not tested, never found clean."""
        cases, held_back = await self._cases(points)
        proven = next((c for c in cases if c.verdict == timing_proof.PROVEN), None)
        if proven is not None:
            return self._confirmed(proven, impact_facts)
        notes = [f"{c.point.where}: {'not shown' if c.verdict == timing_proof.NOT_SHOWN else 'not tested'} "
                 f"({c.judgement.reason})" for c in cases]
        if held_back:
            notes.append(f"not tested: {held_back}")
        if not notes:
            return result
        text = "Proof by delay: " + "; ".join(notes) + "."
        result.summary = f"{result.summary.rstrip()} {text}".strip()
        if held_back or any(c.verdict == timing_proof.UNDECIDED for c in cases):
            result.control_outcome = result.control_outcome or PARTIAL_COVERAGE
            result.limitation = f"{result.limitation} {text}".strip()
        result.guardrail = result.guardrail or next((c.guardrail for c in cases if c.guardrail), None)
        return result

    # -- the inputs ------------------------------------------------------------
    async def _cases(self, points: Sequence[Point]) -> tuple[list[_Case], str]:
        """(the cases run or remembered, why the other inputs got none)."""
        method = (self.exchange.method or "GET").upper()
        if not points:
            return [], ""
        if (why := self._unfit(method)):
            return [], why
        done = self.run.timing_inputs
        cases: list[_Case] = []
        for point in points:
            key = (self.kind, method, self.exchange.url.partition("?")[0], point.where, self._session()[0])
            known = done.get(key)
            if known is not None and known.verdict != timing_proof.PROVEN:
                cases.append(known)     # asked before in this run: its answer stands
                continue
            if len(done) >= self.settings.max_inputs and key not in done:
                return cases, (f"the run's limit of {self.settings.max_inputs} inputs is reached "
                               "(validators.timing_proof.max_inputs)")
            origin = scope_lock.parse_scope_url(self.exchange.url)
            async with origin_quiet.quiet(origin.origin if origin else "", wait_seconds=_IDLE_WAIT_SECONDS,
                                          cancelled=lambda: self.run.cancel.cancelled) as alone:
                if not alone:
                    return cases, "other requests to the target were in flight all the time"
                try:
                    case = await self._case(method, point)
                except _Stopped as stop:
                    return cases, stop.reason
            cases.append(case)
            if case.outcomes:
                done[key] = case
            if case.verdict == timing_proof.PROVEN or case.guardrail or self.run.cancel.cancelled or case.strained:
                break
        return cases, ""

    def _unfit(self, method: str) -> str:
        """Why this request may not carry a delay, "" when it may."""
        if method in _READS or self._is_read(method):
            return ""
        if method != "POST":
            return f"a {method} would store the statement it is sent"
        if not self.run.gate.config.allow_mutating_replay:
            return "a POST needs validators.allow_mutating_replay"
        left, need = self._writes_left(), timing_proof.least_requests()
        if left < need:
            if limit := self.run.gate.finding_limit(self.finding.finding_id, self.leg, need):
                return f"one input needs at least {need} requests, and {limit}"
            return (f"one input needs at least {need} requests and the write ceiling leaves {left} "
                    f"(validators.mutating_ceiling_by_check.{self.leg})")
        return ""

    def _is_read(self, method: str) -> bool:
        """Whether the run's gate itself calls this request harmless."""
        return self.run.gate.classify(method, self.exchange.request_body or None, self.exchange.url,
                                      validator_name=self.leg) == ActionRiskTier.SAFE

    def _writes_left(self) -> int:
        try:
            return self.run.gate.mutating_headroom(self.finding.finding_id or "", self.leg)[0]
        except Exception:  # boundary: an unreadable gate counts as no headroom, so nothing is sent
            return 0

    def _session(self) -> tuple[str | None, dict]:
        from .transport import bind_session
        return bind_session(self.run, replay_headers(self.exchange))

    def _delays(self) -> tuple[int, int]:
        return timing_proof.delays(min(max(self.settings.max_delay_seconds, 2), MAX_DELAY_SECONDS))

    # -- one input -------------------------------------------------------------
    async def _case(self, method: str, point: Point) -> _Case:
        """The judge's conversation (timing_proof.examine) with the real target."""
        budget = self.settings.max_requests_per_input
        if method not in _READS and not self._is_read(method):
            budget = min(budget, self._writes_left())
        texts = point.statements(self.kind)
        short, long = self._delays()
        case = _Case(point, timing_proof.Judgement(timing_proof.UNDECIDED, "nothing was sent"))
        steps = timing_proof.examine(len(texts), short, long, budget)
        try:
            ask = next(steps)
            while True:
                sample = await self._send(method, point, texts, ask, case)
                ask = steps.send(sample)
        except StopIteration as end:
            case.judgement = end.value
        except _Stopped as stop:
            steps.close()
            if not case.outcomes and not stop.guardrail:
                raise
            case.judgement = timing_proof.Judgement(timing_proof.UNDECIDED, stop.reason)
            case.guardrail = stop.guardrail
        return case

    async def _send(self, method: str, point: Point, texts: Sequence[Statement],
                    ask: timing_proof.Ask, case: _Case) -> timing_proof.Sample:
        from harness.run_context import TypedRequest
        if ask.statement is None:
            url, body = self.exchange.url, self.exchange.request_body or ""
        else:
            url, body = point.build(texts[ask.statement].text(point.value, int(ask.delay or 0), self._delays()[1]))
        session_ref, headers = self._session()
        await global_throttle.acquire(self.run)
        out = await self.run.target_transport().execute(
            TypedRequest(method, url, headers=headers, body=body or None, wait_seconds=float(ask.delay or 0)),
            capability=self.leg, session_ref=session_ref, case_ref=self.finding.finding_id or "",
            max_redirects=0)
        if self.run.cancel.cancelled:
            raise _Stopped("the run was cancelled")
        if not out.executed:
            raise _Stopped(f"the run did not send the next request ({out.error or out.outcome})",
                           guardrails.from_outcome(out))
        case.asks.append(ask)
        case.outcomes.append(out)
        if not out.ok or out.status is None or out.elapsed_ms is None:
            return timing_proof.Sample(ask.delay, 0.0, 0)
        size = len(out.body_bytes if out.body_bytes is not None else (out.body or "").encode("utf-8", "replace"))
        return timing_proof.Sample(ask.delay, out.elapsed_ms / 1000.0, out.status, size)

    # -- the confirmation ------------------------------------------------------
    def _confirmed(self, case: _Case, impact_facts: dict | None) -> ValidationResult:
        judgement = case.judgement
        statement = case.point.statements(self.kind)[judgement.statement or 0]
        # The answers of the proof itself: the first one that found the statement is left out.
        tests = [(a, o) for a, o in zip(case.asks, case.outcomes) if a.statement == judgement.statement
                 and a.statement is not None][1:]
        attack = next(o for a, o in tests if a.delay == max(x.delay or 0 for x, _ in tests))
        where = f"{(self.exchange.method or 'GET').upper()} {urlsplit(self.exchange.url).path}"
        times = [{"asked": s.delay, "took": round(s.seconds, 3), "status": s.status, "size": s.size}
                 for s in judgement.samples]
        shown = statement.text(case.point.value, *[self._delays()[1]] * 2)
        result = ValidationResult(
            self.leg, "confirmed", self.finding_class, confidence=0.9, severity="high",
            summary=f"{_LANGUAGE[self.kind]} injection in the {case.point.where} of {where}, proven by "
                    f"delay: {judgement.reason}.",
            evidence=f"Proof by delay ({statement.label}): {shown!r} made the target wait as long as it was "
                     f"asked to; the same text with a zero delay and the page alone stayed quick. "
                     f"{len(times)} requests. The statement only waits: nothing was read or changed.",
            raw_output=json.dumps({"proof": "delay", "statement": statement.label, "slope": judgement.slope,
                                   "requests": times}),
            tested_parameters=case.point.tested, mechanism_classes=(self.finding_class,) if self.kind == SQL else (),
            impact_facts=impact_facts)
        return result.with_artifacts(
            baseline=case.outcomes[0], attack=attack, controls=[o for a, o in tests if not a.delay])
