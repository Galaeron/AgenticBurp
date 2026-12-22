"""The unsafe agent's gates: phases, the dangerous-tool confirmation, budgets.

Phases. A run starts in recon: the read-only traffic tools and unmodified
replays of captured reads. The active phase (mutations, writes) is entered only
by `advance`, and only when the run's live safety gate has
`validators.active_enabled` on. The executor checks every step against the
phase; the prompt saying so is not the control.

Dangerous tools. A tool call in the dangerous set (today: an http_send with a
writing method) goes through a three-state gate: ALLOW (not dangerous),
CONFIRM (needs the operator's yes: the harness asks its approver, and no answer
or no approver is a refusal), DENY (unknown tool). Each decision is logged with
its actor.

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


# approver(tool, args) -> True (yes), False (no) or None (no answer).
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
    """The three-state confirmation gate for a dangerous-tool set."""
    known: frozenset[str]
    approver: Approver | None = None
    log: list[dict] = field(default_factory=list)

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

    async def decide(self, tool: str, args: dict, *, agent: str, base_method: str = "") -> str:
        """"" when the call may run, else the refusal."""
        state = self.classify(tool, args, base_method=base_method)
        if state is ToolDecision.ALLOW:
            return ""
        if state is ToolDecision.DENY:
            self._record(tool, agent, state, "harness", False)
            return f"refused: unknown tool {tool!r}"
        answer = None
        if self.approver is not None:
            answer = self.approver(tool, dict(args or {}))
            if isinstance(answer, Awaitable):
                answer = await answer
        approved = answer is True
        self._record(tool, agent, state, "operator" if self.approver else "harness", approved)
        if approved:
            return ""
        return ("refused: this tool call needs the operator's confirmation, and "
                + ("the operator declined it" if answer is False else "none was given"))

    def _record(self, tool: str, agent: str, state: ToolDecision, actor: str,
                approved: bool) -> None:
        self.log.append({"tool": tool, "agent": agent, "state": state.value, "actor": actor,
                         "approved": approved, "at": time.time()})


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
