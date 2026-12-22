"""The unsafe-mode agent loop: one entry point, `run_unsafe_agent`.

It refuses to start unless unsafe mode is on with a valid acknowledgement and
the target is the acknowledged one (precondition). The harness pins the host;
every send goes through the run's TargetTransport; every step goes through one
gate (executor.Executor); a finding exists only when `lead_proof.prove`
promoted a lead. `python -m harness.unsafe_agent` is the command-line form.
There is no server route.
"""
from __future__ import annotations

import datetime as _dt
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from harness.unsafe_agent.precondition import UnsafeAgentRefused

__all__ = ["AgentResult", "UnsafeAgentRefused", "run_unsafe_agent"]

MODES = ("single", "wave", "parallel")


@dataclass
class AgentResult:
    run_id: str
    target: str
    mode: str
    stop_reason: str
    leads: list = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    decisions: list[dict] = field(default_factory=list)
    tool_gate_log: list[dict] = field(default_factory=list)
    productivity: dict = field(default_factory=dict)
    budgets: dict = field(default_factory=dict)
    agents: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"run_id": self.run_id, "target": self.target, "mode": self.mode,
                "stop_reason": self.stop_reason,
                "leads": [lead.to_dict() for lead in self.leads], "notes": list(self.notes),
                "decisions": list(self.decisions), "tool_gate": list(self.tool_gate_log),
                "productivity": dict(self.productivity), "budgets": dict(self.budgets),
                "agents": list(self.agents)}


def _captured_traffic(target, captured: Sequence[dict], notes: list[str]):
    from harness.unsafe_agent.traffic import TrafficLog, stored_doc
    traffic = TrafficLog()
    for raw in captured or ():
        if not isinstance(raw, dict) or not target.owns(str(raw.get("url") or "")):
            notes.append("a captured exchange not on the pinned target was left out")
            continue
        traffic.add(stored_doc(
            method=str(raw.get("method") or "GET"), url=str(raw["url"]),
            request_headers=raw.get("request_headers"), request_body=raw.get("request_body"),
            response_status=raw.get("response_status"),
            response_headers=raw.get("response_headers"),
            response_body=raw.get("response_body"), source="captured"))
    if not len(traffic):
        raise UnsafeAgentRefused("refused: no captured exchange for the pinned target: the "
                                 "agent replays captured traffic and needs at least one")
    return traffic


async def run_unsafe_agent(config: Any, *, target_url: str, captured: Sequence[dict],
                           model: Any, run_context: Any = None, mode: str = "single",
                           approver: Callable | None = None,
                           limits: Any = None, registry: Any = None,
                           output_dir: Path | str | None = None,
                           session_ref: str | None = None, now: _dt.datetime | None = None,
                           clock: Callable[[], float] | None = None,
                           wave_size: int = 3, max_waves: int = 2,
                           turns_per_agent: int = 8) -> AgentResult:
    """Run the unsafe agent against `target_url` and prove its leads.

    `config` is a LoadedConfig or a config dict (merged over config.yaml); `captured` the operator's exchanges
    (stored-exchange keys) the agent may replay; `model` a local model
    (loop.LocalModel or any object with `name` and `complete`). Without
    `run_context` a run is built for the pinned host alone and closed after.
    `mode`: single (one loop), wave (the top agent may start bounded waves,
    their agents one at a time), parallel (the same, agents concurrent). `approver(tool, args)` answers the
    dangerous-tool confirmations; without one they are refused. With
    `output_dir` the run is listed in the unsafe-run index and each lead's
    outcome recorded for the report."""
    from harness import lead_tiers, unsafe_mode
    from harness.engagement_terms import EngagementTerms
    from harness.run_context import RunContext
    from harness.unsafe_agent import precondition
    from harness.unsafe_agent.executor import TOOLS, Executor
    from harness.unsafe_agent.gates import Budgets, Limits, PhaseGate, ToolGate
    from harness.unsafe_agent.loop import AgentLoop, WaveRunner

    from harness import config_model
    if mode not in MODES:
        raise ValueError(f"mode {mode!r} is not one of {list(MODES)}")
    loaded = config_model.build_config(config)
    config = loaded.data
    target = precondition.admit(loaded, target_url, getattr(model, "name", ""), now=now)
    limits = limits if isinstance(limits, Limits) else Limits.from_mapping(limits)
    notes: list[str] = []
    traffic = _captured_traffic(target, captured, notes)
    owned = None
    if run_context is None:
        owned = run_context = RunContext.create(
            allowed_hosts=[target.host], gate_config=(config or {}).get("validators"),
            config=config, max_requests=limits.max_sends)
    try:
        budgets = Budgets(limits=limits) if clock is None else Budgets(limits=limits, clock=clock)
        executor = Executor(
            target=target, transport=run_context.target_transport(), traffic=traffic,
            budgets=budgets, session_ref=session_ref,
            phase_gate=PhaseGate(active_enabled=bool(run_context.gate.config.active_enabled)),
            tool_gate=ToolGate(known=TOOLS, approver=approver))
        executor.notes += notes
        runner = None
        if mode != "single":
            runner = WaveRunner(executor, model, wave_size=wave_size, max_waves=max_waves,
                                parallel=mode == "parallel", turns_per_agent=turns_per_agent)
            executor.wave_runner = runner
        loop = AgentLoop(executor, model)
        stop = await loop.run()
        agents = [{"agent": "agent", "turns": loop.turns, "stop_reason": stop}]
        agents += runner.rows if runner is not None else []
        proven = await executor.prove_all(registry=registry, run_context=run_context,
                                          run_id=run_context.run_id,
                                          unsafe_on=unsafe_mode.switch_on(loaded))
    finally:
        if owned is not None:
            await owned.aclose()
    if output_dir is not None:
        ack = unsafe_mode.acknowledgement(EngagementTerms.from_config(loaded))
        unsafe_mode.record_run(output_dir, run_id=run_context.run_id, target=target_url,
                               ack=ack, kind="unsafe_agent")
        for lead in proven:
            lead_tiers.record(output_dir, lead, run_id=run_context.run_id)
    return AgentResult(
        run_id=run_context.run_id, target=target.origin, mode=mode, stop_reason=stop,
        leads=proven, notes=list(executor.notes), decisions=list(executor.decisions),
        tool_gate_log=list(executor.tool_gate.log),
        productivity={"total": executor.productivity.total,
                      "overclaims": executor.productivity.overclaims,
                      "steps": list(executor.productivity.steps)},
        budgets=budgets.snapshot(), agents=agents)
