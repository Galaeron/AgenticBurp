"""The unsafe agent's gates: phases, the dangerous-tool confirmation, budgets.

Phases. A run starts in recon: the read-only traffic tools and unmodified
replays of captured reads. The active phase (mutations, writes) is entered only
by `advance`, and only when the run's live safety gate has
`validators.active_enabled` on. The executor checks every step against the
phase; the prompt saying so is not the control.

Dangerous tools. A tool call in the dangerous set (an http_send, a fuzz or a
coded check that would write, a bash command that asks to send writes) goes through a three-state gate: ALLOW (not dangerous),
CONFIRM (needs the operator's yes: the harness asks its approver, and no answer
or no approver is a refusal), DENY (unknown tool). A lead proof that would
replay writes is a CONFIRM too, asked once per lead (`decide_proof`). The
operator's approval rules (approvals.py) can only make a state stricter. Each
decision is logged with its actor, the rule it matched and its answer, and
handed to the sink (the run's ledger) when one is set.

Budgets. Turns, model tokens, sends and wall-clock seconds (with the recon step
count, the settings `unsafe_agent.limits.*`; Limits.from_settings reads them).
The last `wrap_up_turns` turns, and the last `wrap_up_seconds`, are a reserve:
in it the agent may only propose leads and finish, so a run always ends with
time to prove what it found.
"""
from __future__ import annotations

import dataclasses
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from harness.unsafe_agent import approvals
from harness.unsafe_agent.approvals import ToolDecision

RECON, ACTIVE = "recon", "active"
PHASES = (RECON, ACTIVE)

# The budgets the settings (`unsafe_agent.limits.*`) and a run's start body set;
# the wrap-up reserve stays the agent's own.
SETTABLE_LIMITS = ("max_turns", "max_tokens", "max_sends", "wall_clock_seconds", "recon_steps")


def question_args(request: Any) -> dict:
    """What a callable approver(tool, args) gets about a question on built requests."""
    first = request.requests[0]
    args = {"method": request.method, "url": request.url or first.url, "body": first.body,
            "headers": dict(first.headers), "sends": request.sends}
    if request.lead_id:
        args.update(lead_id=request.lead_id, proof_replay=True)
    return args


# An approver: an object with `ask(request)` (approvals.CliApprover,
# approvals.QueueApprover) or a callable approver(tool, args); either answers
# True (yes), False (no) or None (no answer), directly or awaited.
Approver = Callable[[str, dict], "Awaitable[bool | None] | bool | None"]


@dataclass
class PhaseGate:
    """The run's phase; active needs validators.active_enabled."""
    active_enabled: bool
    phase: str = RECON

    def advance(self) -> str:
        if self.phase == ACTIVE:
            return ""
        if not self.active_enabled:
            return ("refused: the active phase needs validators.active_enabled; this run "
                    "stays in recon")
        self.phase = ACTIVE
        return ""

    def refusal(self, *, active_step: bool, phase: str | None = None) -> str:
        current = phase or self.phase
        if active_step and current != ACTIVE:
            return ("refused: an active step (a mutation or a write) in the recon phase; "
                    "advance to the active phase first")
        return ""


@dataclass
class ToolGate:
    """The three-state confirmation gate for a dangerous-tool set, narrowed by
    the operator's approval rules (approvals.RuleSet: the stricter state wins)."""
    known: frozenset[str]
    approver: Any = None
    log: list[dict] = field(default_factory=list)
    rules: Any = None
    sink: Callable[[dict], None] | None = None

    @staticmethod
    def dangerous(tool: str, args: dict) -> bool:
        from harness.unsafe_agent.http_send import SAFE_METHODS
        if tool == "bash":
            return (args or {}).get("writes") is True
        if tool not in approvals.SENDS_REQUESTS:
            return False
        method = str((args or {}).get("method") or "").upper()
        return bool(method) and method not in SAFE_METHODS

    def classify(self, tool: str, args: dict, *, base_method: str = "") -> ToolDecision:
        if tool not in self.known:
            return ToolDecision.DENY
        probe = dict(args or {})
        if tool in approvals.SENDS_REQUESTS and not probe.get("method"):
            probe["method"] = base_method
        return ToolDecision.CONFIRM if self.dangerous(tool, probe) else ToolDecision.ALLOW

    async def decide_requests(self, tool: str, requests: list, *, agent: str,
                              step: Any = None) -> str:
        """`decide` for a call whose requests are built: the question shows them, and a yes
        covers exactly them (kept on `step`)."""
        writes = sum(1 for r in requests if r.writes)
        question = approvals.request_shown(tool, requests, agent=agent,
                                           sends=len(requests) if tool == "fuzz" else 0)
        state = ToolDecision.CONFIRM if writes else ToolDecision.ALLOW
        rule = self.rule_for(question)
        reason = await self.settle(question, state)
        asked = writes or (rule is not None and rule.decision is ToolDecision.CONFIRM)
        if not reason and step is not None and asked:
            step.allow(requests)
            if rule is not None:
                step.rules.add(rule)
        return reason

    def rule_for(self, request: Any) -> Any:
        return self.rules.match(request) if self.rules is not None else None

    def deny_by_rule(self, tool: str, agent: str, request: Any, rule: Any) -> None:
        """Log a request that a rule denied as it was about to leave."""
        self._record(approvals.request_shown(tool, [request], agent=agent), rule.decision,
                     "operator-rule", False, rule.label, "deny")

    def asks(self, tool: str, request: Any, agent: str) -> bool:
        """Whether a rule wants the operator asked about this built request."""
        rule = self.rule_for(approvals.request_shown(tool, [request], agent=agent))
        return rule is not None and rule.decision is ToolDecision.CONFIRM

    def denied(self, tool: str, requests: list, *, agent: str) -> str:
        """"" unless a rule denies one of these built requests; asks nothing."""
        for request in requests:
            rule = self.rule_for(approvals.request_shown(tool, [request], agent=agent))
            if rule is not None and rule.decision is ToolDecision.DENY:
                self.deny_by_rule(tool, agent, request, rule)
                return f"refused: the operator's approval rule {rule.label!r} denies this call"
        return ""

    async def decide(self, tool: str, args: dict, *, agent: str, base_method: str = "",
                     base_url: str = "", step: Any = None) -> str:
        """"" when the call may run, else the refusal."""
        state = self.classify(tool, args, base_method=base_method)
        request = approvals.request_of(tool, args, agent=agent, base_method=base_method,
                                       base_url=base_url)
        reason = await self.settle(request, state, dict(args or {}))
        rule = self.rule_for(request)
        if not reason and step is not None and rule is not None \
                and rule.decision is ToolDecision.CONFIRM:
            step.rules.add(rule)        # the pages this call reads under it were approved
        return reason

    def sends_under(self, tool: str, args: dict, *, agent: str) -> Callable[[str, str], str]:
        """For a tool that picks requests of its own (a page's reads, a fuzzed path): a
        check of (method, url) against the operator's rules, "" or the refusal. The rule
        the call itself was admitted under is answered; any other rule that would ask
        refuses, because one request of many cannot stop to ask."""
        rules = self.rules
        if rules is None:
            return lambda method, url: ""
        admitted = rules.match(approvals.request_of(tool, args, agent=agent))

        def refusal(method: str, url: str) -> str:
            request = approvals.send_request_of(tool, method, url, agent=agent)
            rule = rules.match(request)
            if rule is None or rule.decision is ToolDecision.ALLOW or (
                    rule is admitted and rule.decision is ToolDecision.CONFIRM):
                return ""
            self._record(request, rule.decision, "operator-rule", False, rule.label, "deny")
            how = ("denies" if rule.decision is ToolDecision.DENY
                   else "needs your own http_send for")
            return f"refused: the operator's approval rule {rule.label!r} {how} {request.path}"
        return refusal

    async def decide_proof(self, *, lead_id: str, requests: list) -> str:
        """"" when a lead's replay may send `requests` (all it may send, in order), else
        the refusal. One question per lead, a CONFIRM like an agent's own write: the
        operator's rules may only make it stricter, no answer or no approver refuses."""
        return await self.settle(approvals.proof_question(
            requests, lead_id=lead_id, sends=sum(1 for r in requests if r.writes)),
            ToolDecision.CONFIRM)

    async def settle(self, request: Any, state: ToolDecision, args: dict | None = None) -> str:
        """The rules, then the operator when it takes a yes: "" or the refusal."""
        args = question_args(request) if args is None else args
        tool = request.tool
        rule = self.rules.match(request) if self.rules is not None else None
        if rule is not None:
            state = approvals.stricter(state, rule.decision)
        label = rule.label if rule is not None else ""
        if state is ToolDecision.ALLOW:
            if rule is not None:
                self._record(request, state, "operator-rule", True, label, "allow")
            return ""
        if state is ToolDecision.DENY:
            ruled = rule is not None and rule.decision is ToolDecision.DENY
            self._record(request, state, "operator-rule" if ruled else "harness", False, label,
                         "deny")
            if tool not in self.known:
                return f"refused: unknown tool {tool!r}"
            return f"refused: the operator's approval rule {label!r} denies this call"
        answer = None
        if self.approver is not None:
            ask = getattr(self.approver, "ask", None)
            answer = ask(request) if ask is not None else self.approver(tool, args)
            if isinstance(answer, Awaitable):
                answer = await answer
        approved = answer is True
        # The one who answered when the approver records it (QueueApprover), else its own name.
        answered_by = getattr(self.approver, "answered_by", None)
        answerer = answered_by.get(request.request_id) if isinstance(answered_by, dict) else None
        actor = str(answerer or (getattr(self.approver, "actor", "operator")
                                 if self.approver is not None else "harness"))
        self._record(request, state, actor, approved, label,
                     "yes" if approved else "no" if answer is False else "none")
        if approved:
            return ""
        return ("refused: this tool call needs the operator's confirmation, and "
                + ("the operator declined it" if answer is False else "none was given"))

    def _record(self, request: Any, state: ToolDecision, actor: str, approved: bool,
                rule: str, answer: str) -> None:
        entry = {"tool": request.tool, "agent": request.agent, "state": state.value,
                 "actor": actor, "approved": approved, "rule": rule,
                 "request": request.ledger_line, "answer": answer, "at": time.time()}
        self.log.append(entry)
        if self.sink is not None:
            self.sink(dict(entry))


@dataclass(frozen=True)
class Limits:
    """A run's budgets. The field defaults equal the config_model defaults of
    `unsafe_agent.limits.*`; a run's limits come from from_settings, which reads
    the configured values (any value above zero, no upper bound)."""
    max_turns: int = 40
    max_tokens: int = 400_000
    max_sends: int = 500
    wall_clock_seconds: float = 1800.0
    wrap_up_turns: int = 2
    wrap_up_seconds: float = 120.0
    recon_steps: int = 12

    @classmethod
    def from_settings(cls, config: Any, overrides: dict | None = None) -> "Limits":
        """The configured `unsafe_agent.limits` of `config` (typed settings, a
        LoadedConfig or a dict), with `overrides` (a run's own values) over them."""
        from harness import config_model
        section = config_model.section_of(config, "unsafe_agent").limits
        base = cls(**{name: getattr(section, name) for name in SETTABLE_LIMITS})
        return cls.from_mapping(overrides, base=base)

    @classmethod
    def from_mapping(cls, values: dict | None, *, base: "Limits | None" = None) -> "Limits":
        """`base` (default: the field defaults) with `values` over it. A settable
        budget must be above zero; the wrap-up reserve may be zero."""
        values = dict(values or {})
        unknown = set(values) - set(cls.__dataclass_fields__)
        if unknown:
            raise ValueError(f"unknown unsafe agent limits {sorted(unknown)}")
        limits = dataclasses.replace(base or cls(), **values)
        for name in cls.__dataclass_fields__:
            value = getattr(limits, name)
            if isinstance(value, bool) or not isinstance(value, (int, float)) or value != value:
                raise ValueError(f"unsafe agent limit {name} must be a number")
            if value < 0 or (value == 0 and name in SETTABLE_LIMITS):
                raise ValueError(f"unsafe agent limit {name} must be above zero")
        return limits


@dataclass
class Budgets:
    """The run's spend against its Limits. One instance is shared by every
    agent of the run (single, wave or parallel)."""
    limits: Limits = field(default_factory=Limits)
    clock: Callable[[], float] = time.monotonic
    turns: int = 0
    tokens: int = 0
    sends: int = 0
    started: float = -1.0
    # What the supervisor's reviews took of the turns and tokens above.
    review_turns: int = 0
    review_tokens: int = 0

    def __post_init__(self) -> None:
        if self.started < 0:
            self.started = self.clock()

    @property
    def elapsed(self) -> float:
        return self.clock() - self.started

    def stop_reason(self) -> str:
        """Why the run must stop now, or ""."""
        lim = self.limits
        if self.turns >= lim.max_turns:
            return f"turn budget spent ({self.turns} of {lim.max_turns})"
        if self.tokens >= lim.max_tokens:
            return f"token budget spent ({self.tokens} of {lim.max_tokens})"
        if self.elapsed >= lim.wall_clock_seconds:
            return f"wall-clock budget spent ({self.elapsed:.0f}s of {lim.wall_clock_seconds:.0f}s)"
        return ""

    @property
    def in_wrap_up(self) -> bool:
        lim = self.limits
        return (lim.max_turns - self.turns <= lim.wrap_up_turns
                or lim.wall_clock_seconds - self.elapsed <= lim.wrap_up_seconds)

    def charge_turn(self, tokens: int = 0) -> None:
        self.turns += 1
        self.tokens += max(0, int(tokens or 0))

    def charge_review(self) -> None:
        """One turn for a review of the supervisor, taken before its call."""
        self.turns += 1
        self.review_turns += 1

    def charge_review_tokens(self, tokens: int) -> None:
        self.tokens += tokens
        self.review_tokens += tokens

    def sends_spent(self) -> str:
        """"" while a send is left, else the refusal."""
        if self.sends >= self.limits.max_sends:
            return (f"refused: send budget spent ({self.sends} of {self.limits.max_sends} "
                    "sends); nothing was sent")
        return ""

    def take_send(self) -> str:
        """Reserve one send: "" when taken, else the refusal (nothing taken)."""
        reason = self.sends_spent()
        if not reason:
            self.sends += 1
        return reason

    def snapshot(self) -> dict[str, Any]:
        lim = self.limits
        return {"turns": [self.turns, lim.max_turns], "tokens": [self.tokens, lim.max_tokens],
                "sends": [self.sends, lim.max_sends],
                "seconds": [round(self.elapsed, 1), lim.wall_clock_seconds],
                "wrap_up": self.in_wrap_up}
