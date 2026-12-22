"""The unsafe agent's gates: phases, the dangerous-tool confirmation, budgets.

Phases. A run starts in recon: the read-only traffic tools and unmodified
replays of captured reads. The active phase (mutations, writes) is entered only
by `advance`, and only when the run's live safety gate has
`validators.active_enabled` on. The executor checks every step against the
phase; the prompt saying so is not the control.

Dangerous tools. A tool call in the dangerous set (today: an http_send with a
writing method) goes through a three-state gate: ALLOW (not dangerous),
CONFIRM (needs the operator's yes: the harness asks its approver, and no answer
or no approver is a refusal), DENY (unknown tool). The operator's approval
rules (approvals.py) can only make a state stricter. Each decision is logged
with its actor, the rule it matched and its answer, and handed to the sink
(the run's ledger) when one is set.

Budgets. Turns, model tokens, sends (500 by default) and wall-clock seconds.
The last `wrap_up_turns` turns, and the last `wrap_up_seconds`, are a reserve:
in it the agent may only propose leads and finish, so a run always ends with
time to prove what it found.
"""
from __future__ import annotations

import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

RECON, ACTIVE = "recon", "active"
PHASES = (RECON, ACTIVE)

DEFAULT_MAX_SENDS = 500


class ToolDecision(str, Enum):
    ALLOW = "allow"
    CONFIRM = "confirm"
    DENY = "deny"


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
        if tool != "http_send":
            return False
        method = str((args or {}).get("method") or "").upper()
        return bool(method) and method not in SAFE_METHODS

    def classify(self, tool: str, args: dict, *, base_method: str = "") -> ToolDecision:
        if tool not in self.known:
            return ToolDecision.DENY
        probe = dict(args or {})
        if tool == "http_send" and not probe.get("method"):
            probe["method"] = base_method
        return ToolDecision.CONFIRM if self.dangerous(tool, probe) else ToolDecision.ALLOW

    async def decide(self, tool: str, args: dict, *, agent: str, base_method: str = "",
                     base_url: str = "") -> str:
        """"" when the call may run, else the refusal."""
        from harness.unsafe_agent import approvals
        state = self.classify(tool, args, base_method=base_method)
        request = approvals.request_of(tool, args, agent=agent, base_method=base_method,
                                       base_url=base_url)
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
            answer = ask(request) if ask is not None else self.approver(tool, dict(args or {}))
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
                 "request": request.summary, "answer": answer, "at": time.time()}
        self.log.append(entry)
        if self.sink is not None:
            self.sink(dict(entry))


@dataclass(frozen=True)
class Limits:
    max_turns: int = 40
    max_tokens: int = 400_000
    max_sends: int = DEFAULT_MAX_SENDS
    wall_clock_seconds: float = 1800.0
    wrap_up_turns: int = 2
    wrap_up_seconds: float = 120.0
    recon_steps: int = 12

    @classmethod
    def from_mapping(cls, values: dict | None) -> "Limits":
        values = dict(values or {})
        unknown = set(values) - set(cls.__dataclass_fields__)
        if unknown:
            raise ValueError(f"unknown unsafe agent limits {sorted(unknown)}")
        limits = cls(**values)
        for name in cls.__dataclass_fields__:
            if getattr(limits, name) < 0:
                raise ValueError(f"unsafe agent limit {name} is negative")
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

    def take_send(self) -> str:
        """Reserve one send: "" when taken, else the refusal (nothing taken)."""
        if self.sends >= self.limits.max_sends:
            return (f"refused: send budget spent ({self.sends} of {self.limits.max_sends} "
                    "sends); nothing was sent")
        self.sends += 1
        return ""

    def snapshot(self) -> dict[str, Any]:
        lim = self.limits
        return {"turns": [self.turns, lim.max_turns], "tokens": [self.tokens, lim.max_tokens],
                "sends": [self.sends, lim.max_sends],
                "seconds": [round(self.elapsed, 1), lim.wall_clock_seconds],
                "wrap_up": self.in_wrap_up}
