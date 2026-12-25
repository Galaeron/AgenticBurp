"""The one step every request of an unsafe agent run passes just before it leaves.

Whoever builds a request (a tool call of the model, a coded check, a proof replay, a
page in the browser, a session check), the transport that is about to send it asks
the run's `Admission` first: run_context_send.admit_hop, wire_raw, admitted_socket and
the browser router each do, for every hop. In order:

  1. the run is not cancelled and not paused;
  2. a write is sent in the active phase only. A request is a write when any method it
     asks for is one (request_meaning: a method override counts as the method it names);
  3. a write that travels as a read passes the run's safety gate as the write it is;
  4. the operator's approval rules, for every method and path the request asks for;
  5. a write, or a request a rule wants confirmed, is covered by an answer of the
     operator. The tool that runs decides what an answer covers (`Step`);
  6. the pause and the cancel again, because an answer can take minutes;
  7. one send of the run's budget.

A shell command's requests leave from a container: the egress proxy applies the same
rules there (shell.py, egress_proxy.AgentPolicy), with its share of the same budget.

What an answer covers:
  call    the requests that were shown, each once; nothing else is asked for later
          (http_send, fuzz, a lead's replay).
  check   run_check: writes to the shown method, origin and path, with the values the
          check picks, up to the stated number (the check's write ceiling). Another
          method, origin or path asks again; after a "no" the check writes no more.
  proof   a lead's coded proof: the same, and the number is for the whole lead.
The clean-up of a change that a check made (a send marked as a restore) follows from
the approved write: it asks nothing more, there are never more of them than writes, and
a pause, a cancel or a spent budget lets it finish. It is counted, so a run's sends can
pass its cap by its clean-ups, at most one for each write; no new request does.
"""
from __future__ import annotations

import asyncio
import contextlib
import contextvars
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from harness import request_meaning
from harness.security import is_identity_credential_header
from harness.unsafe_agent import approvals
from harness.unsafe_agent.approvals import ToolDecision
from harness.unsafe_agent.gates import Budgets, PhaseGate, ToolGate
from harness.unsafe_agent.request_view import SentRequest

CALL, CHECK, PROOF = "call", "check", "proof"


@dataclass
class Step:
    """What one tool call or one proof may send without asking (again)."""
    agent: str = "harness"
    tool: str = "http_send"
    kind: str = CALL
    phase: str | None = None                 # the phase a wave fixed
    built: list[SentRequest] = field(default_factory=list)
    exact: Counter = field(default_factory=Counter)      # request key -> copies left
    rules: set = field(default_factory=set)              # the asking rules a yes answered
    lead_id: str = ""
    most_writes: int = 0                     # check, proof: writes in all
    places: set = field(default_factory=set)             # their places answered yes (place_of)
    writes: int = 0
    cleanups: int = 0
    declined: str = ""
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    def allow(self, requests: Iterable[SentRequest], copies: int = 1) -> None:
        for request in requests:
            self.exact[request.key] += copies

    def follows(self, cleanup: bool) -> bool:
        """Whether this is the clean-up of a write that this step made."""
        return cleanup and self.cleanups < self.writes

    def covers(self, request: SentRequest, *, cleanup: bool) -> bool:
        if self.exact[request.key] > 0 or self.follows(cleanup):
            return True
        return self.kind != CALL and self.writes < self.most_writes \
            and place_of(request) in self.places

    def sent(self, request: SentRequest, *, cleanup: bool) -> None:
        if self.follows(cleanup):
            self.cleanups += 1
            return
        if self.exact[request.key] > 0:
            self.exact[request.key] -= 1
        self.writes += request.writes


def place_of(request: SentRequest) -> tuple:
    """What a yes to one write of a check covers: its methods, its origin, its paths."""
    parts = urlsplit(request.url)
    port = parts.port or {"http": 80, "https": 443}.get(parts.scheme)
    return (request.methods, (parts.scheme, parts.hostname, port), tuple(request_meaning.plain_path(p) for p in request.paths))


_STEP: contextvars.ContextVar[Step | None] = contextvars.ContextVar("unsafe_agent_step",
                                                                    default=None)


def current_step() -> Step:
    """The step this task works for; a request outside any step has nothing approved."""
    return _STEP.get() or Step()


@contextlib.contextmanager
def step_scope(step: Step) -> Iterator[Step]:
    token = _STEP.set(step)
    try:
        yield step
    finally:
        _STEP.reset(token)


@dataclass(frozen=True)
class Refusal:
    """Why a request does not leave. `outcome` is the transport's word for it."""
    outcome: str
    reason: str


@dataclass
class Admission:
    """One run's admission step."""
    budgets: Budgets
    phase: PhaseGate
    tool_gate: ToolGate
    paused: Callable[[], str]
    cancelled: Callable[[], bool] = lambda: False
    gate: Any = None                         # the run's SafetyGate
    run_budget: Any = None                   # the run's RequestBudget, reserved after this step

    # -- the step --------------------------------------------------------------

    async def admit(self, method: str, url: str, headers: Any = None, body: Any = None, *,
                    capability: str = "", identity: str = "", cleanup: bool = False
                    ) -> Refusal | None:
        """None when this request may leave now (its send is taken from the budget), else
        why not. Waits for the operator when the step asks for itself."""
        step, request = current_step(), self.request(method, url, headers, body, identity)
        refused, ask = self._judge(step, request, capability, cleanup)
        while refused is None and ask is not None:
            if step.kind == CALL:
                return Refusal("blocked", self._not_shown(step, request, ask))
            async with step.lock:       # copies of one request wait for one answer
                refused, ask = self._judge(step, request, capability, cleanup)
                if refused is None and ask is not None:
                    refused = await self._ask(step, request, ask, capability)
            if refused is None:
                refused, ask = self._judge(step, request, capability, cleanup)
        return refused or self._take(step, request, ask, cleanup)

    def admit_now(self, method: str, url: str, headers: Any = None, body: Any = None, *,
                  capability: str = "", identity: str = "") -> Refusal | None:
        """`admit` for a caller that cannot wait: what would need an answer is refused."""
        step, request = current_step(), self.request(method, url, headers, body, identity)
        refused, ask = self._judge(step, request, capability, False)
        if refused is None and ask is not None:
            refused = Refusal("blocked", self._not_shown(step, request, ask))
        return refused or self._take(step, request, None, False)

    def give_back(self, sends: int = 1) -> None:
        """An admitted request was refused by a later limit and did not leave."""
        self.budgets.sends = max(0, self.budgets.sends - sends)

    # -- its parts -------------------------------------------------------------

    @staticmethod
    def request(method: str, url: str, headers: Any, body: Any, identity: str) -> SentRequest:
        """The request as an answer names it. A credential header is the identity's, which
        is named instead."""
        kept = [(k, v) for k, v in request_meaning.header_pairs(headers)
                if not is_identity_credential_header(k)]
        return SentRequest.of(method, url, kept, body, identity)

    def held(self, *, cleanup: bool = False) -> Refusal | None:
        if cleanup:
            return None
        if self.cancelled():
            return Refusal("cancelled", "refused: the run is cancelled")
        cause = self.paused()
        return Refusal("cancelled", f"refused: the run is paused ({cause})") if cause else None

    def _judge(self, step: Step, request: SentRequest, capability: str, cleanup: bool
               ) -> tuple[Refusal | None, Any]:
        """(why it may not leave, None), (None, why it needs an answer) or (None, None)."""
        held = self.held(cleanup=step.follows(cleanup))
        if held is not None:
            return held, None
        writes = request.writes
        reason = self.phase.refusal(active_step=writes, phase=step.phase)
        if reason:
            return Refusal("blocked", reason), None
        if writes and request.method in request_meaning.READS and self.gate is not None:
            decision = self.gate.authorize(validator_name=capability, method=request.meant,
                                           url=request.url, body=request.body or None)
            if not decision.allowed:
                return Refusal("blocked", f"refused: {decision.reason}"), None
        rule = self.tool_gate.rule_for(approvals.request_shown(step.tool, [request],
                                                               agent=step.agent))
        if rule is not None and rule.decision is ToolDecision.DENY:
            self.tool_gate.deny_by_rule(step.tool, step.agent, request, rule)
            return Refusal("blocked", f"refused: the operator's approval rule {rule.label!r} "
                                      f"denies {request.meant} {request.paths[0]}"), None
        asks = rule is not None and rule.decision is ToolDecision.CONFIRM
        if not writes and not (asks and rule not in step.rules):
            return None, None
        if step.covers(request, cleanup=cleanup):
            return None, None
        if step.kind != CALL and step.declined:
            return Refusal("blocked", step.declined), None
        if step.kind != CALL and writes and step.writes >= step.most_writes:
            return Refusal("blocked", f"refused: this {step.kind} has made the {step.most_writes} "
                                      "writing sends it may make"), None
        spent = self.budgets.sends_spent()
        if spent:       # a yes could not send it
            return Refusal("budget_exhausted", spent), None
        return None, (rule if asks else "write")

    @staticmethod
    def _not_shown(step: Step, request: SentRequest, ask: Any) -> str:
        where = f"{request.meant} {request.paths[0]}"
        if ask == "write":
            return (f"refused: {step.tool} may not send {where} here: it is not a request the "
                    "operator was shown and approved")
        return f"refused: the operator's approval rule {ask.label!r} needs your own http_send " \
               f"for {request.paths[0]}"

    async def _ask(self, step: Step, request: SentRequest, ask: Any, capability: str
                   ) -> Refusal | None:
        """The operator's answer about `request`, kept on the step."""
        if step.kind == PROOF:
            question = approvals.proof_question([request], lead_id=step.lead_id,
                                                sends=step.most_writes - step.writes, values=True,
                                                check=capability)
        else:
            question = approvals.request_shown(step.tool, [request], agent=step.agent,
                                               sends=step.most_writes - step.writes,
                                               check=capability, values=request.writes)
        reason = await self.tool_gate.settle(question, ToolDecision.CONFIRM)
        if reason:
            step.declined = reason
            return Refusal("blocked", reason)
        if request.writes:
            step.places.add(place_of(request))
        else:
            step.allow([request], copies=max(1, step.most_writes))
        return None

    def _take(self, step: Step, request: SentRequest, ask: Any, cleanup: bool) -> Refusal | None:
        reason = "" if step.follows(cleanup) else self.budgets.take_send()
        if step.follows(cleanup):       # never left undone for want of budget, and counted
            self.budgets.sends += 1
            if getattr(self.run_budget, "remaining", None) == 0:
                self.run_budget.allow_over()
        if reason:
            return Refusal("budget_exhausted", reason)
        step.sent(request, cleanup=cleanup)
        return None


def of(ctx: Any) -> Admission | None:
    """The admission step of a run, or None for a run that is not an unsafe agent's."""
    found = getattr(ctx, "admission", None)
    return found if isinstance(found, Admission) else None


class AdmittedTransport:
    """A transport that has no run of its own (a test's stand-in), behind the step."""

    def __init__(self, transport: Any, admission: Admission):
        self.transport, self.admission = transport, admission

    async def send(self, method: str, url: str, **kw: Any) -> Any:
        from harness.run_context_requests import ExecutionOutcome
        refused = await self.admission.admit(method, url, kw.get("headers"), kw.get("body"),
                                             capability=str(kw.get("capability") or ""),
                                             identity=str(kw.get("session_ref") or ""))
        if refused is not None:
            return ExecutionOutcome(outcome=refused.outcome, error=refused.reason, final_url=url)
        return await self.transport.send(method, url, **kw)
