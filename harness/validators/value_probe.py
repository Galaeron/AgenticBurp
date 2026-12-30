"""What code_eval, argument_option and page_directives share: one input at a time, its limits,
its writes, its closing repeats and the words of the result.

A check says which inputs it takes (`candidates`) and how one is examined (`examine`); it
never sends by itself but through the `Probe` it is given:

  Probe.ask       one request of the examination, at most max_requests_per_input of them;
  Probe.proves    the closing repeats, on top of that and only for something about to be
                  confirmed: attack and control as often, in a secret random order
                  (random_order.follows), then the captured request once more;
  Probe.calls     the same for a call to our listener.

Every request carries words and numbers of its own, so an answer can never fit by being an
old one or somebody else's. Reads by default. A POST the gate itself calls a read is one;
any other POST, PUT or PATCH needs allow_mutating_replay and an entry of the check's own in
mutating_ceiling_by_check with room for WRITES_NEEDED. A PUT or PATCH ends with the captured
request, which puts the value back; what a POST made stays, and the result says so.
"""
from __future__ import annotations

import html
import re
import secrets
from abc import abstractmethod
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote_plus, urlsplit

from harness import global_throttle, guardrails, run_changes, scope_lock
from harness.control_outcome import PARTIAL_COVERAGE
from harness.models import Finding, HttpExchange
from harness.safety_gate import ActionRiskTier
from . import effects as fx
from .base import ValidationResult, Validator
from .call_proof import ANY_ADDRESS, PROVEN, CallProof, closing_calls
from .callback_listener import callback_listener
from .injection_targets import (QUERY, coverage_note, mutate, param_targets, replay_headers,
                                select_targets, tested_inputs)
from .random_order import READ_REPEATS, follows
from .readiness import Refusal

__all__ = ["CONFIRMED", "Case", "LEAD", "MAX_INPUTS", "MAX_REQUESTS", "NEGATIVE", "Probe", "Stop",
           "UNDECIDED", "ValueProbeValidator", "WRITES_NEEDED", "WRITE_REPEATS", "returned", "texts", "word"]

MAX_REQUESTS = 12       # one input, before the closing repeats
MAX_INPUTS = 20         # one run
WRITE_REPEATS = 3       # a side, for a write
WRITES_NEEDED = MAX_REQUESTS + 2 * WRITE_REPEATS + 1
_MAX_PARAMS = 6         # one request
_GRACE = 1.0            # a call that must not come may still be on its way (seconds)

CONFIRMED, LEAD, NEGATIVE, UNDECIDED = "confirmed", "lead", "negative", "undecided"
_READS = ("GET",)
_REPLAYED = ("GET", "POST", "PUT", "PATCH")
_UNICODE = re.compile(r"\\u([0-9a-fA-F]{4})")


def word() -> str:
    """Eight random letters without vowels, so no word of a page."""
    return "".join(secrets.choice("bcdfghjkmnpqrstvwxz") for _ in range(8))


def texts(body: str | None) -> tuple[str, ...]:
    """`body` as it is and with each common escaping undone."""
    raw = body or ""
    spelled = _UNICODE.sub(lambda m: chr(int(m[1], 16)), raw).replace('\\"', '"').replace("\\/", "/").replace("\\n", "\n")
    return tuple(dict.fromkeys((raw, html.unescape(raw), html.unescape(html.unescape(raw)),
                                unquote_plus(raw), spelled, html.unescape(spelled))))


def returned(literal: str, body: str | None) -> bool:
    """Whether the text we sent came back, in any common spelling."""
    return any(literal in text for text in texts(body))


@dataclass
class Case:
    """What one input gave."""
    kind: str
    detail: str
    evidence: str = ""
    attack: Any = None
    controls: tuple = ()
    baseline: Any = None
    untested: list[str] = field(default_factory=list)   # what of this input was not asked, and why
    guardrail: dict | None = None
    unsteady: bool = False      # it failed its repeats: the page answers by turns or by chance


def is_get(exchange: HttpExchange) -> bool:
    return (exchange.method or "GET").upper() == "GET"


class Stop(Exception):
    """This input cannot be examined further."""

    def __init__(self, reason: str, guardrail: dict | None = None, *, run_over: bool = False) -> None:
        super().__init__(reason)
        self.reason, self.guardrail, self.run_over = reason, guardrail, run_over


@dataclass
class Probe:
    """One input under examination."""
    leg: "ValueProbeValidator"
    finding: Finding
    exchange: HttpExchange
    loc: str
    param: str
    read_only: bool
    limit: int
    sent: int = 0
    artifacts: list[str] = field(default_factory=list)      # of the writes, for the change log
    untested: list[str] = field(default_factory=list)

    @property
    def where(self) -> str:
        return f"{'query' if self.loc == QUERY else 'body'} parameter {self.param!r}"

    @property
    def method(self) -> str:
        return (self.exchange.method or "GET").upper()

    async def ask(self, value: str) -> Any:
        """The answer to the request with `value` in the input."""
        if self.sent >= self.limit:
            raise Stop(f"the limit of {self.limit} requests an input was reached")
        return await self._valued(value)

    async def _valued(self, value: str) -> Any:
        return await self.leg.watched(self, value, lambda: self._send(*self.leg.shaped(self, value)))

    async def _send(self, url: str, body: str, restore_ref: str = "") -> Any:
        from harness.run_context import TypedRequest
        from .transport import bind_session
        run = self.leg.run_context
        session_ref, headers = bind_session(run, replay_headers(self.exchange))
        await global_throttle.acquire(run)
        out = await run.target_transport().execute(
            TypedRequest(self.method, url, headers=headers, body=body or None, restore_ref=restore_ref, answer_note=self.leg.answer_note),
            capability=self.leg.name, session_ref=session_ref, case_ref=self.finding.finding_id or "",
            max_redirects=0, allow_cancelled_cleanup=bool(restore_ref))
        if not out.executed:
            raise Stop(f"the run did not send the next request ({out.error or out.outcome})",
                       guardrails.from_outcome(out), run_over=True)
        self.sent += 1
        if not self.read_only and not restore_ref and out.artifact_id:
            self.artifacts.append(out.artifact_id)
        if not out.ok or out.status is None:
            raise Stop("a request got no answer")
        if out.status in (429, 503):
            raise Stop(f"the target answered {out.status}", run_over=True)
        return out

    async def _again(self, value: str) -> Any:
        """One request of the closing repeats, outside the limit."""
        return await self._valued(value)

    async def captured(self) -> Any:
        """The captured request; for a write, what puts its value back."""
        ref = "" if self.read_only else f"{self.leg.name}_restore:{self.param}"
        return await self._send(self.exchange.url, self.exchange.request_body or "", ref)

    @property
    def repeats(self) -> int:
        return READ_REPEATS if self.read_only else self.leg.write_repeats

    async def proves(self, attack: Callable[[], tuple[str, Callable[[Any], bool]]],
                     *controls: Callable[[], tuple[str, Callable[[Any], bool]]], order: list[bool] | None = None) -> bool:
        """Whether every answer is its own side's, in a random order. Each side makes a fresh
        (value, test of its answer) for every request; several controls take turns."""
        turns = [side for _ in range(self.repeats) for side in controls][:self.repeats]
        secrets.SystemRandom().shuffle(turns)
        left = iter(turns)

        async def one(side: Callable[[], tuple[str, Callable[[Any], bool]]]) -> bool:
            value, fits = side()
            return fits(await self._again(value))

        def attacking() -> Awaitable[bool | None]:
            return one(attack)

        def controlling() -> Awaitable[bool | None]:
            return one(next(left))
        return await follows(attacking, controlling, self.repeats, order) is True

    # -- calls to our listener ---------------------------------------------------
    async def called(self, listener: Any, make: Callable[[str], str], *,
                     must_not: bool = False) -> tuple[bool, Any]:
        """(whether the address of this one request was called, its answer)."""
        token = listener.token()
        out = await self.ask(make(listener.url(token)))
        wait = min(_GRACE, self.leg.timeout) if must_not else self.leg.timeout
        return await listener.wait_for_any([token], timeout=wait) is not None, out

    async def calls(self, listener: Any, attack: Callable[[str], str], control: Callable[[str], str]) -> CallProof:
        """The closing repeats of a call (call_proof.py)."""
        return await closing_calls(listener, self._again, attack, control, timeout=self.leg.timeout, repeats=self.repeats)


class ValueProbeValidator(Validator):
    """The shared leg. A subclass sets name, mechanism_class, finding_classes, TITLE and
    SEVERITY and implements `examine`."""
    active = True
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS})
    polling_excluded = True
    mechanism_class = ""
    TITLE = ""
    SEVERITY = "high"
    IMPACT: dict | None = None
    writes_needed = WRITES_NEEDED       # of one input of a write
    write_repeats = WRITE_REPEATS
    # What evidence keeps of an answer instead of its body (TypedRequest.answer_note); None: all of it.
    answer_note: Callable[[int, str], str] | None = None

    def __init__(self, *, allowed_hosts: list[str] | None = None, timeout: float = 5.0, run_context: Any = None,
                 collaborator: Any = None, oob_callbacks_enabled: bool = True,
                 max_requests_per_input: int = MAX_REQUESTS, max_inputs: int = MAX_INPUTS) -> None:
        self.allowed_hosts = list(allowed_hosts or [])
        self.timeout = float(timeout)
        self.run_context = run_context
        self._collaborator = collaborator
        self.oob_callbacks_enabled = oob_callbacks_enabled
        # The number is a limit of the check: a setting can lower it, not raise it.
        self.max_requests = max(1, min(int(max_requests_per_input), MAX_REQUESTS))
        self.max_inputs = max(0, int(max_inputs))

    # -- what a subclass says ----------------------------------------------------
    @classmethod
    def candidates(cls, exchange: HttpExchange, finding: Finding | None = None) -> list[tuple[str, str]]:
        """The inputs this check may examine, in order."""
        method = (exchange.method or "GET").upper()
        return [t for t in param_targets(exchange) if t[0] == QUERY or method not in _READS]

    @abstractmethod
    async def examine(self, probe: Probe) -> Case:
        """What one input gives."""

    def shaped(self, probe: Probe, value: str) -> tuple[str, str]:
        """The captured request (address, body) with `value` in the probe's input."""
        return mutate(probe.exchange, probe.loc, probe.param, value)

    async def watched(self, probe: Probe, value: str, send: Callable[[], Awaitable[Any]]) -> Any:
        """The answer that is judged for `value`: that of the request itself, or what another page shows of it."""
        return await send()

    def write_room(self, finding: Finding) -> int:
        """The writes one input may take, its closing repeats and the captured request included."""
        return self.writes_needed

    # -- routing -----------------------------------------------------------------
    def claims_class(self, finding: Finding, exchange: HttpExchange | None = None) -> bool:
        """Only its own class, whatever other labels it is also asked for."""
        return bool(exchange is None or Validator.applies(self, finding, exchange))

    @classmethod
    def readiness(cls, q: Any) -> Refusal | None:
        q.mechanism = f"{cls.name}.random_order"
        if q.method not in _REPLAYED:
            return Refusal("unsupported", "unsupported_boundary", f"a {q.method} is not replayed by this check")
        if not cls.candidates(q.exchange):
            return Refusal("needs_prerequisite", "missing_parameter",
                           "no captured query or body parameter fits this check")
        if q.method not in _READS and q.writes_refused_by_run:
            return Refusal("policy_denied", "mutating_policy_denied",
                           "this request is a write and needs explicit mutating replay permission")
        return None

    # -- a proof by a call to our listener -----------------------------------------
    async def by_call(self, probe: Probe, attack: Callable[[str], str], twin: Callable[[str], str], literal: str,
                      what: str, neighbour: Callable[[Any], Awaitable[Case | None]] | None = None) -> Case | None:
        """`attack` and `twin` put an address of ours into a value; only the attack's may be
        called, and `literal` must not come back. `neighbour` says when another class explains
        the call. None when no address was called."""
        listener, why = callback_listener(self._collaborator, self.oob_callbacks_enabled, probe.exchange.url)
        if listener is None:
            probe.untested.append(f"calls to our listener: {why}")
            return None

        def clean(answer: Any) -> bool:
            return not returned(literal, answer.body)
        hit, out = await probe.called(listener, attack)
        if not hit:
            if why := getattr(listener, "unavailable_reason", lambda url: "")(probe.exchange.url):
                probe.untested.append(f"calls to our listener: {why}")
            return None
        if not clean(out):
            return Case(LEAD, f"{what}, but {literal!r} came back as text too")
        fetched, bare = await probe.called(listener, twin, must_not=True)
        any_address = Case(LEAD, "the server calls any address it finds in this value, so nothing was processed: check it "
                                 "for server-side request forgery (ssrf)")
        if fetched:
            return any_address
        if neighbour is not None and (other := await neighbour(listener)) is not None:
            return other
        proof = await probe.calls(listener, attack, twin)
        if proof.verdict == ANY_ADDRESS:
            return any_address
        if proof.verdict != PROVEN or not all(map(clean, proof.attacks)):
            return Case(NEGATIVE, f"{what}, but not every time")
        return Case(CONFIRMED, what,
                    f"Our listener saw the random address of that one request and {literal!r} did not come back. The twin "
                    f"{twin('<address>')!r} was not called. {probe.repeats} requests a side in a random order, each "
                    f"with an address of its own, all agreed.", out, (bare,))

    # -- the run -------------------------------------------------------------------
    def _result(self, status: str, summary: str, **extra: Any) -> ValidationResult:
        return ValidationResult(self.name, status, self.mechanism_class, summary=summary,
                                mechanism_classes=(self.mechanism_class,), **extra)

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        method = (exchange.method or "GET").upper()
        if self.allowed_hosts and not scope_lock.host_in_scope(exchange.url, self.allowed_hosts):
            why = "target origin is out of scope"
            return self._result("skipped", why, guardrail=guardrails.make("scope", reason=why).to_dict())
        if method not in _REPLAYED:
            return self._result("skipped", f"a {method} is not replayed by this check; nothing was sent")
        targets, coverage = select_targets(finding, self.candidates(exchange, finding), _MAX_PARAMS,
                                           exchange=exchange)
        note = coverage_note(coverage, finding, exchange)
        if not targets:
            return self._result("skipped", "no input of the captured request fits this check; nothing was sent" + note,
                                control_outcome=coverage)
        read_only = method in _READS or self.run_context.gate.classify(
            method, exchange.request_body or None, exchange.url, validator_name=self.name) == ActionRiskTier.SAFE
        cases, held_back, guardrail = await self._cases(finding, exchange, targets, read_only)
        return self._verdict(finding, exchange, targets, cases, held_back, guardrail, coverage, note)

    def _write_refusal(self, finding: Finding) -> tuple[str, dict | None]:
        """Why this write may not be sent now, ("", None) when it may."""
        config = self.run_context.gate.config
        if not config.allow_mutating_replay:
            why = "the request is a write and validators.allow_mutating_replay is off"
            return why, guardrails.make("mutating_replay_off", reason=why).to_dict()
        entry = self.name in (config.mutating_ceiling_by_check or {})
        try:
            left, used, _ = self.run_context.gate.mutating_headroom(finding.finding_id or "", self.name)
        except Exception:  # boundary: an unreadable gate counts as no headroom, so nothing is sent
            left, used = 0, 0
        if entry and left >= self.writes_needed:
            return "", None
        limit = guardrails.finding_limit(self.run_context.gate, finding.finding_id, self.name, self.writes_needed)
        if entry and limit:
            return f"one input of a write needs {self.writes_needed} requests, and {limit.reason}", limit.to_dict()
        why = (f"one input of a write needs {self.writes_needed} requests; "
               + (f"the ceiling leaves {left}" if entry else "the check has no ceiling of its own")
               + f" (validators.mutating_ceiling_by_check.{self.name})")
        code = "ceiling_missing" if not entry else "ceiling_reached" if used else "ceiling_too_low"
        return why, guardrails.make(code, check=self.name, required=self.writes_needed, reason=why).to_dict()

    async def _cases(self, finding: Finding, exchange: HttpExchange, targets: Sequence[tuple[str, str]],
                     read_only: bool) -> tuple[list[tuple[Probe, Case]], str, dict | None]:
        """(the inputs examined or remembered, why the others were not, the guardrail behind it)."""
        from .transport import bind_session
        done = self.run_context.probed_inputs
        session = bind_session(self.run_context, replay_headers(exchange))[0]
        cases: list[tuple[Probe, Case]] = []
        for loc, param in targets:
            key = (self.name, (exchange.method or "GET").upper(), exchange.url.partition("?")[0], loc, param, session)
            probe = Probe(self, finding, exchange, loc, param, read_only,
                          self.max_requests if read_only else min(self.max_requests, self.write_room(finding) - 2 * self.write_repeats - 1))
            known = done.get(key)
            if known is not None and known.kind != CONFIRMED:
                cases.append((probe, known))        # asked before in this run: its answer stands
                continue
            if known is None and sum(k[0] == self.name for k in done) >= self.max_inputs:
                return cases, (f"the run's limit of {self.max_inputs} inputs is reached "
                               f"(validators.{self.name}.max_inputs)"), None
            if not read_only:
                why, guardrail = self._write_refusal(finding)
                if why:
                    return cases, why, guardrail
            done[key] = Case(UNDECIDED, "it is being examined")     # an input asked twice at once is asked once
            case, over = await self._one(probe)
            if probe.sent:
                done[key] = case
            else:
                del done[key]
            cases.append((probe, case))
            if case.kind == CONFIRMED or over:
                break
        return cases, "", None

    async def _one(self, probe: Probe) -> tuple[Case, bool]:
        """(the input's case, whether the run ends here)."""
        over = False
        try:
            case = await self.examine(probe)
            if case.kind == CONFIRMED:
                case.baseline = await probe.captured()
        except Stop as stop:
            case, over = Case(UNDECIDED, stop.reason, guardrail=stop.guardrail), stop.run_over
        if not probe.read_only and probe.sent:
            await self._put_back(probe, case)
        case.untested = probe.untested
        return case, over

    async def _put_back(self, probe: Probe, case: Case) -> None:
        """A PUT or PATCH ends with the captured request; what a POST made is named."""
        if probe.method == "POST":
            case.detail += (f". LEFT CHANGED: {len(probe.artifacts)} POST(s) with test values were sent; "
                            "whatever they stored is still there")
            return
        back = case.baseline
        ok, detail = False, ""
        try:
            back = back or await probe.captured()
            ok, detail = back.status < 400, f"the captured request was sent again: HTTP {back.status}"
        except Stop as stop:
            detail = stop.reason
        run_changes.mark_restore(self.run_context, probe.artifacts, ok=ok, detail=detail)
        case.detail += ". The captured value was sent again" if ok else (
            f". LEFT CHANGED: the captured value could not be put back ({detail})")

    # -- the words -------------------------------------------------------------------
    def _verdict(self, finding: Finding, exchange: HttpExchange, targets: list[tuple[str, str]],
                 cases: list[tuple[Probe, Case]], held_back: str, guardrail: dict | None, coverage: str,
                 note: str) -> ValidationResult:
        at = f"{(exchange.method or 'GET').upper()} {urlsplit(exchange.url).path}"
        tested = tested_inputs(finding, targets)
        proven = next(((p, c) for p, c in cases if c.kind == CONFIRMED), None)
        if proven is not None:
            probe, case = proven
            return self._result(
                "confirmed", f"{self.TITLE} in the {probe.where} of {at}: {case.detail}.", confidence=0.95,
                severity=self.SEVERITY, evidence=f"{case.evidence} [{probe.sent} requests]", tested_parameters=tested,
                impact_facts=dict(self.IMPACT) if self.IMPACT else None,
            ).with_artifacts(baseline=case.baseline, attack=case.attack, controls=case.controls)
        if not cases:
            return self._result("skipped", f"{at}: not tested: {held_back}{note}", guardrail=guardrail,
                                control_outcome=coverage)
        lines = "; ".join(f"{p.where}: {c.kind} ({c.detail})" for p, c in cases)
        gaps = [f"{p.where}: {gap}" for p, c in cases for gap in c.untested]
        gaps += [f"{p.where}: {c.detail}" for p, c in cases if c.kind == UNDECIDED] + ([held_back] if held_back else [])
        leads = [f"{p.where} of {at}: {c.detail}" for p, c in cases if c.kind == LEAD]
        settled = any(c.kind in (NEGATIVE, LEAD) for _, c in cases)
        head = (f"LEAD, not confirmed ({self.TITLE}): " + "; ".join(leads) if leads else
                f"{self.TITLE} not shown at {at}" if settled else f"{self.TITLE} not decided at {at}")
        return self._result(
            "not_confirmed" if settled else "inconclusive",
            f"{head}. {lines}." + (f" Not tested: {'; '.join(gaps)}." if gaps else "") + note,
            confidence=0.3 if leads else 0.0, tested_parameters=tested,
            control_outcome=coverage or (PARTIAL_COVERAGE if gaps else ""), limitation="; ".join(gaps),
            manual_verification="; ".join(leads),
            guardrail=guardrail or next((c.guardrail for _, c in cases if c.guardrail), None))
