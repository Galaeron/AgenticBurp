"""Sub-agents of an autonomous run (mode `auto`).

An agent may start others with a task of their own (`start_agent`), write to
them (`message_agent`), look at the whole tree (`view_agents`) and wait for one
to finish (`wait_agents`). They run at the same time as the agent that started
them, at most `max_parallel` working at once, `max_agents` in the run and
MAX_DEPTH levels deep.

Every sub-agent steps through the run's one Executor: the pinned host, the phase
gate, the operator's confirmations and the budgets are the run's, not its own.
A message is model-written text; the receiver sees it fenced, as data. When a
sub-agent ends, its report goes to the agent that started it.
"""
from __future__ import annotations

import asyncio
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

MAX_DEPTH = 2
RUNNING, FINISHED, STOPPED = "running", "finished", "stopped"
_NAME = re.compile(r"[^a-z0-9_-]+")
# Names with a meaning of their own: the top agent, and who the notebook, the gate log and
# the steer box call the harness and the operator.
_RESERVED = frozenset({"agent", "harness", "operator"})
_MESSAGE = 4_000
_WAIT_CAP = 600.0


@dataclass
class SubAgent:
    name: str
    parent: str
    task: str
    depth: int
    status: str = RUNNING
    turns: int = 0
    report: str = ""
    skills: list[str] = field(default_factory=list)
    job: Any = field(default=None, repr=False)

    def row(self) -> dict:
        return {"agent": self.name, "started_by": self.parent, "task": self.task[:200],
                "status": self.status, "turns": self.turns, "report": self.report[:600]}


@dataclass
class AgentPool:
    """The run's sub-agents. `make_loop(name, depth, task, skills)` builds an
    agent loop on the run's executor (run.py passes it)."""
    make_loop: Callable[[str, int, str, list[str]], Any]
    max_agents: int = 12
    max_parallel: int = 3
    agents: dict[str, SubAgent] = field(default_factory=dict)
    inbox: dict[str, list[dict]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self._slots = asyncio.Semaphore(max(1, self.max_parallel))
        self._changed = asyncio.Event()

    def children(self, name: str) -> list[SubAgent]:
        return [a for a in self.agents.values() if a.parent == name]

    def running(self, name: str = "") -> list[SubAgent]:
        """The agents still working: all of them, or those `name` started."""
        return [a for a in self.agents.values()
                if a.status == RUNNING and (not name or a.parent == name)]

    # -- the tools -----------------------------------------------------------

    def start(self, args: dict, *, parent: str, depth: int) -> dict:
        task = args.get("task")
        if not isinstance(task, str) or not task.strip():
            return {"refused": "refused: start_agent takes {\"task\": what to test and how}"}
        if depth >= MAX_DEPTH:
            return {"refused": f"refused: agents are at most {MAX_DEPTH} levels deep"}
        if len(self.agents) >= self.max_agents:
            return {"refused": f"refused: this run's limit of {self.max_agents} agents is reached"}
        wanted = args.get("name")
        base = _NAME.sub("-", wanted.lower()).strip("-")[:40] if isinstance(wanted, str) else ""
        base = base or f"agent-{len(self.agents) + 1}"
        name, n = base, 2
        while name in self.agents or name in _RESERVED:
            name, n = f"{base}-{n}", n + 1
        skills = args.get("skills")
        agent = SubAgent(name=name, parent=parent, task=task.strip()[:_MESSAGE], depth=depth + 1,
                         skills=[str(s) for s in skills][:4] if isinstance(skills, list) else [])
        self.agents[name] = agent
        agent.job = asyncio.get_running_loop().create_task(self._run(agent))
        return {"agent": name, "started": True, "working_at_once": self.max_parallel}

    async def _run(self, agent: SubAgent) -> None:
        loop, reason = None, ""
        try:
            loop = self.make_loop(agent.name, agent.depth, agent.task, agent.skills)
            async with self._slots:
                reason = await loop.run()
        except asyncio.CancelledError:
            reason = "stopped with the run"
            raise
        except Exception as e:  # boundary: one agent's failure is reported to its parent
            reason = f"failed ({type(e).__name__})"
        finally:
            agent.turns = getattr(loop, "turns", 0)
            agent.status = FINISHED if reason == "finished" else STOPPED
            agent.report = (getattr(loop, "report", "") or "")[:_MESSAGE] or f"({reason})"
            self._deliver(agent.parent, agent.name, f"{agent.name} {agent.status}: {agent.report}")

    def message(self, args: dict, *, sender: str) -> dict:
        to, text = str(args.get("agent") or ""), args.get("message")
        if not isinstance(text, str) or not text.strip():
            return {"refused": "refused: message_agent takes {\"agent\", \"message\"}"}
        target = self.agents.get(to)
        if target is None and to != "agent":
            return {"refused": f"refused: no agent named {to!r}", "agents": sorted(self.agents)}
        if target is not None and target.status != RUNNING:
            return {"refused": f"refused: {to} has ended ({target.status}); its report is in "
                               "view_agents"}
        self._deliver(to, sender, text.strip()[:_MESSAGE])
        return {"delivered": True, "agent": to}

    def _deliver(self, to: str, sender: str, text: str) -> None:
        self.inbox.setdefault(to, []).append({"from": sender, "message": text})
        self._changed.set()

    def take(self, name: str) -> list[dict]:
        """The messages waiting for `name` (each is delivered once)."""
        return self.inbox.pop(name, [])

    async def wait(self, args: dict, *, waiter: str) -> dict:
        """Until a message is there for `waiter` or none of its agents works. A
        waiting sub-agent gives up its working slot, so its own agents can run."""
        held = waiter in self.agents
        if held:
            self._slots.release()
        try:
            await self._wait(args, waiter)
        finally:
            if held:
                await self._slots.acquire()
        return {"still_running": [a.name for a in self.running(waiter)],
                "messages_waiting": len(self.inbox.get(waiter, ())),
                "agents": [a.row() for a in self.children(waiter)]}

    async def _wait(self, args: dict, waiter: str) -> None:
        seconds = args.get("seconds")
        limit = float(seconds) if isinstance(seconds, (int, float)) \
            and not isinstance(seconds, bool) and seconds > 0 else 120.0
        loop = asyncio.get_running_loop()
        end = loop.time() + min(limit, _WAIT_CAP)
        while not self.inbox.get(waiter) and self.running(waiter):
            left = end - loop.time()
            if left <= 0:
                break
            self._changed.clear()
            try:
                await asyncio.wait_for(self._changed.wait(), left)
            except asyncio.TimeoutError:
                break

    def view(self) -> dict:
        return {"agents": [a.row() for a in self.agents.values()], "limit": self.max_agents}

    async def close(self, *, cancel: bool = False) -> None:
        """Let every agent end (a spent budget or a pause ends each at its next
        turn), or cancel them; returns once none is left."""
        while jobs := [a.job for a in self.agents.values() if a.job and not a.job.done()]:
            for job in jobs if cancel else ():
                job.cancel()
            await asyncio.gather(*jobs, return_exceptions=True)
