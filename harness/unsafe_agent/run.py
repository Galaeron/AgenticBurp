"""The unsafe agent's run: `run_unsafe_agent`, its AgentResult and the modes.

The package docstring (harness.unsafe_agent) describes the loop; this module wires
the precondition, the gates, the executor and the loop for one run.
"""
from __future__ import annotations

import dataclasses
import datetime as _dt
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from harness import engagement_terms, identity_headers, target_request_policy, tool_runner_tags
from harness.target_request_policy import TargetRequestPolicy
from harness import planted_secrets
from harness.unsafe_agent import tools_script
from harness.unsafe_agent.precondition import UnsafeAgentRefused

__all__ = ["AgentResult", "UnsafeAgentRefused", "run_unsafe_agent"]

MODES = ("single", "wave", "parallel", "auto")
# mode auto: sub-agents in the run, working at once, and turns for each.
AUTO_AGENTS, AUTO_PARALLEL, AUTO_TURNS = 12, 3, 60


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
    paused: dict | None = None
    steer: list[dict] = field(default_factory=list)
    evidence: list[dict] = field(default_factory=list)
    # The run's notes, to-dos and coverage list (notebook.Notebook.to_dict): the
    # agents' own words, not findings.
    notebook: dict = field(default_factory=dict)
    # The supervisor's reviews (supervisor.Supervisor.view); {} while it is off.
    supervisor: dict = field(default_factory=dict)
    # The scripts the agent wrote, with their requests and what the harness decided (tools_script).
    scripts: list[dict] = field(default_factory=list)
    # model_egress.egress_state for the run's model: cloud model, redaction on.
    model_egress: dict = field(default_factory=dict)
    # What the run's model calls cost (model_cost.RunSpend.snapshot; {} when not tracked).
    model_cost: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"run_id": self.run_id, "target": self.target, "mode": self.mode,
                "stop_reason": self.stop_reason,
                "leads": [lead.to_dict() for lead in self.leads], "notes": list(self.notes),
                "decisions": list(self.decisions), "tool_gate": list(self.tool_gate_log),
                "productivity": dict(self.productivity), "budgets": dict(self.budgets),
                "agents": list(self.agents), "paused": self.paused,
                "steer": list(self.steer), "evidence": list(self.evidence),
                "notebook": dict(self.notebook), "model_egress": dict(self.model_egress),
                "model_cost": dict(self.model_cost), "supervisor": dict(self.supervisor),
                **({"scripts": list(self.scripts)} if self.scripts else {})}


def _identities_for(target: Any, run_context: Any, session_ref: str | None, lease: Any) -> Any:
    """The identities the run may send as: the operator's for the target's host."""
    from harness.unsafe_agent.identities import Identities
    found = Identities(origin=target.origin, sessions=getattr(run_context, "sessions", None),
                       default_ref=session_ref, lease=lease)
    if found.sessions is not None:
        found.add_registered(target.host)
    return found


def _team(executor: Any, model: Any, mode: str, wave_size: int, max_waves: int,
          turns_per_agent: int) -> Any:
    """Give the run its helpers: a wave runner (returned), or in auto the pool."""
    from harness.unsafe_agent.agents import AgentPool
    from harness.unsafe_agent.executor import StepContext
    from harness.unsafe_agent.loop import AgentLoop, WaveRunner
    from harness.unsafe_agent.tools_traffic import preload
    if mode in ("wave", "parallel"):
        executor.wave_runner = WaveRunner(executor, model, wave_size=wave_size,
                                          max_waves=max_waves, parallel=mode == "parallel",
                                          turns_per_agent=turns_per_agent)
    elif mode == "auto":
        def make_loop(name: str, depth: int, task: str, skills: list[str]) -> Any:
            preload(executor, name, skills)
            return AgentLoop(executor, model, hypothesis=task, max_turns=AUTO_TURNS,
                             ctx=StepContext(agent=name, depth=depth, own_track=True))
        executor.pool = AgentPool(make_loop, max_agents=AUTO_AGENTS, max_parallel=AUTO_PARALLEL)
    return executor.wave_runner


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
    if captured and not len(traffic):
        raise UnsafeAgentRefused("refused: no captured exchange is on the pinned target; give "
                                 "one that is, or none: the agent then finds its own")
    return traffic


async def run_unsafe_agent(config: Any, *, target_url: str, captured: Sequence[dict],
                           model: Any, run_context: Any = None, mode: str = "single",
                           approver: Any = None,
                           limits: Any = None, registry: Any = None,
                           output_dir: Path | str | None = None,
                           session_ref: str | None = None, now: _dt.datetime | None = None,
                           clock: Callable[[], float] | None = None,
                           wave_size: int = 3, max_waves: int = 2,
                           turns_per_agent: int = 8, rules: Any = None,
                           decision_sink: Callable[[str, dict], None] | None = None,
                           steer: Any = None, pause_dir: Path | str | None = None,
                           resume: Any = None,
                           put_blob: Callable[[bytes], str] | None = None,
                           handle: Any = None) -> AgentResult:
    """Run the unsafe agent against `target_url` and prove its leads.

    `config` is a LoadedConfig or a config dict (merged over config.yaml); `captured` the operator's exchanges
    (stored-exchange keys) the agent may replay; empty, the agent starts from the
    target's address and crawls. `model` a local model
    (loop.LocalModel or any object with `name` and `complete`). Without
    `run_context` a run is built for the pinned host alone and closed after.
    `mode`: single (one loop), wave (the top agent may start bounded waves,
    their agents one at a time), parallel (the same, agents concurrent), auto (agents
    start sub-agents with tasks of their own, agents.py). `approver(tool, args)` answers the
    dangerous-tool confirmations (or `approver.ask(request)`); without one they are refused. With
    `output_dir` the run is listed in the unsafe-run index and each lead's
    outcome recorded for the report.

    The operator's controls: `rules` (approvals.RuleSet) narrow the tool gate;
    `approver` may be an approvals.CliApprover / QueueApprover; `decision_sink(run_id,
    entry)` receives every gate decision and every review of the supervisor (approvals.ledger_sink writes the run's
    ledger); `steer` (operations.SteerBox) feeds operator notes into the next turn.
    On an environment failure the run pauses: nothing is proved and its state is
    saved under `pause_dir` (default `output_dir`); `resume` (operations.PauseState)
    continues such a run with its saved target, mode and limits (passing other
    limits is refused). `put_blob(bytes) -> sha256` copies the exchanges of each
    proven lead to the evidence store (default with `output_dir`:
    store.put_evidence_blob). `handle` (operations.RunHandle) is attached to the
    run's executor and run context before the first turn: its holder reads the
    run's progress, pauses it (operator_paused) or cancels its run context."""
    target_url, mode, limits = _resumed_terms(resume, target_url, mode, limits)
    if mode not in MODES:
        raise ValueError(f"mode {mode!r} is not one of {list(MODES)}")
    run = _admitted(config, target_url, mode, limits, model, resume, now)
    traffic, notes = _start_traffic(run, captured)
    owned = None
    if run_context is None:
        owned = run_context = _owned_context(run)
    run.run_context = run_context
    planted_secrets.arm(run.loaded.typed, run_context, target_url)
    tag = tool_runner_tags.bind_run_tag(run_context.run_id)     # a cancel ends its tools by it
    # Every tool this run starts obeys its config's terms, whoever started the process.
    policy = TargetRequestPolicy.from_config(run.loaded)
    terms = engagement_terms.bind(policy.terms or engagement_terms.EngagementTerms())
    try:
        with target_request_policy.bound(policy):
            await _session(run, traffic, notes, _Controls(
                clock=clock, decision_sink=decision_sink, session_ref=session_ref,
                approver=approver, rules=rules, steer=steer, handle=handle, wave_size=wave_size,
                max_waves=max_waves, turns_per_agent=turns_per_agent, registry=registry),
                run_context=run_context)
    finally:
        engagement_terms.unbind(terms)
        tool_runner_tags.unbind_run_tag(tag)
        if owned is not None:
            await owned.aclose()
    if run.sink is not None and run.sink.failures:
        run.executor.notes.append(f"{len(run.sink.failures)} gate decisions could not be "
                                  "written to the ledger")
    pause_row = _pause_row(run, pause_dir if pause_dir is not None else output_dir)
    evidence = _evidence(run, put_blob, output_dir)
    if output_dir is not None:
        _record(run, output_dir)
    return _result(run, pause_row, evidence)


@dataclass
class _Controls:
    """The operator's controls and wave shape for one run's executor."""
    clock: Callable[[], float] | None
    decision_sink: Callable[[str, dict], None] | None
    session_ref: str | None
    approver: Any
    rules: Any
    steer: Any
    handle: Any
    wave_size: int
    max_waves: int
    turns_per_agent: int
    registry: Any = None


@dataclass
class _AgentRun:
    """One run's state, passed explicitly between run_unsafe_agent's steps."""
    loaded: Any
    target: Any
    target_url: str
    mode: str
    limits: Any
    model: Any
    resume: Any
    supervisor: Any = None          # supervisor.Supervisor when it is on
    run_context: Any = None
    budgets: Any = None
    sink: Any = None
    executor: Any = None
    runner: Any = None
    stop: str = ""
    agents: list[dict] = field(default_factory=list)
    paused: Any = None
    proven: list = field(default_factory=list)
    # The notebook, the endpoints found and the top agent's steps, for a pause.
    workspace: dict = field(default_factory=dict)


def _resumed_terms(resume: Any, target_url: str, mode: str, limits: Any) -> tuple[str, str, Any]:
    """The run's target, mode and limits: a resumed run's own, refusing another target
    or new limits; otherwise as given."""
    from harness.unsafe_agent import precondition
    if resume is None:
        return target_url, mode, limits
    if target_url and precondition.host_of(target_url) != precondition.host_of(
            resume.target_url):
        raise UnsafeAgentRefused("refused: --resume continues the paused run's own "
                                 f"target ({resume.target_url}), not {target_url}")
    if limits is not None:
        raise UnsafeAgentRefused("refused: a resumed run keeps the limits it was "
                                 "started with")
    return resume.target_url, resume.mode, resume.limits


def _admitted(config: Any, target_url: str, mode: str, limits: Any, model: Any, resume: Any,
              now: _dt.datetime | None) -> _AgentRun:
    """The loaded config, the target the precondition admits, the run's limits and, when
    it is on, the supervisor with its model checked like the agent's."""
    from harness import config_model
    from harness.unsafe_agent import precondition, supervisor
    loaded = config_model.build_config(config)
    target = precondition.admit(loaded, target_url, getattr(model, "name", ""), now=now)
    settings, reviewer = supervisor.Settings.of(loaded), None
    if settings.enabled:
        reviewer = supervisor.Supervisor(settings, supervisor.model_for(
            settings, model, precondition.cloud_allowed(loaded)))
    return _AgentRun(loaded=loaded, target=target, target_url=target_url, mode=mode, supervisor=reviewer,
                     limits=_limits_for(limits, loaded, resume), model=model, resume=resume)


def _start_traffic(run: _AgentRun, captured: Sequence[dict]) -> tuple[Any, list[str]]:
    """The exchanges the agent may replay (a resumed run's saved ones, else the captured
    ones on the target) and the run's first notes."""
    from harness.unsafe_agent import operations
    notes: list[str] = []
    resume = run.resume
    if resume is not None:
        traffic = operations.restore_traffic(run.target, resume.exchanges)
        notes += list(resume.notes) + [f"resumed from run {resume.run_id} "
                                       f"(paused: {resume.cause})"]
    else:
        traffic = _captured_traffic(run.target, captured, notes)
    return traffic, notes


def _owned_context(run: _AgentRun) -> Any:
    """A run context for the pinned host alone, closed when the run ends."""
    from harness.run_context import RunContext
    config = run.loaded.data
    return RunContext.create(
        allowed_hosts=[run.target.host], gate_config=(config or {}).get("validators"),
        config=config, max_requests=max(0, run.limits.max_sends - _spent_sends(run.resume)))


def _spent_sends(resume: Any) -> int:
    """The sends a paused run had made: they stay spent."""
    return max(0, int(((resume.spent if resume is not None else None) or {}).get("sends") or 0))


@identity_headers.leased
async def _session(run: _AgentRun, traffic: Any, notes: list[str], ctl: _Controls, *,
                   run_context: Any, identity_lease: Any) -> None:
    """The agents and their proofs, under one lease of the host's identities: an
    adopted session is gone when the run ends."""
    _build_executor(run, traffic, notes, ctl, identity_lease)
    await _drive(run)


def _build_executor(run: _AgentRun, traffic: Any, notes: list[str], ctl: _Controls,
                    identity_lease: Any) -> None:
    """The run's budgets, decision sink, executor and helpers (_team); a resumed run's
    progress restored onto them."""
    from harness.unsafe_agent.approvals import DecisionSink
    from harness.unsafe_agent.executor import TOOLS, Executor
    from harness.unsafe_agent.gates import ACTIVE, Budgets, PhaseGate, ToolGate
    run_context, limits = run.run_context, run.limits
    if hasattr(run.model, "bind_run"):
        run.model.bind_run(run_context, spent_usd=(run.resume.spent or {}).get("cost_usd")
                           if run.resume is not None else None)
    run.budgets = (Budgets(limits=limits) if ctl.clock is None
                   else Budgets(limits=limits, clock=ctl.clock))
    run.sink = DecisionSink(ctl.decision_sink, run_context.run_id) if ctl.decision_sink else None
    executor = run.executor = Executor(
        target=run.target, transport=run_context.target_transport(), traffic=traffic,
        budgets=run.budgets, session_ref=ctl.session_ref,
        phase_gate=PhaseGate(active_enabled=bool(run_context.gate.config.active_enabled)),
        tool_gate=ToolGate(known=TOOLS, approver=ctl.approver, rules=ctl.rules, sink=run.sink),
        shell=_shell_for(run.loaded, run.target, run_context, notes), run_context=run_context,
        registry=ctl.registry, run_id=run_context.run_id,
        identities=_identities_for(run.target, run_context, ctl.session_ref, identity_lease))
    executor.scripts = tools_script.of(run.loaded, executor)
    if run.supervisor is not None:
        executor.supervisor, run.supervisor.sink = run.supervisor, run.sink
        if run.supervisor.model is not run.model and hasattr(run.supervisor.model, "bind_run"):
            run.supervisor.model.bind_run(run_context)      # the run's own cost ledger
    executor.notes += notes
    executor.steer = ctl.steer if ctl.steer is not None else executor.steer
    if ctl.handle is not None:
        ctl.handle.attach(executor, run_context)
    if executor.shell is not None:
        executor.shell.stopped = lambda: executor.admission.held() is not None
        executor.shell.rules = ctl.rules.for_proxy() if ctl.rules is not None else []
    run.runner = _team(executor, run.model, run.mode, ctl.wave_size, ctl.max_waves,
                       ctl.turns_per_agent)
    if run.resume is not None:
        _restore(executor, run.runner, run.resume, run.target, ACTIVE)


async def _drive(run: _AgentRun) -> None:
    """The top agent (and whoever it starts) to the end, then the proofs of their
    leads unless the run paused."""
    from harness import unsafe_mode
    from harness.unsafe_agent.loop import AgentLoop
    executor, pool = run.executor, run.executor.pool
    loop = AgentLoop(executor, run.model)
    if run.resume is not None:
        loop.memory.earlier = [str(x) for x in (run.resume.workspace.get("steps") or ())]
    ended = False
    try:
        run.stop = await loop.run()
        if pool is not None:
            await pool.close()      # each stops at its next turn once a budget is spent
        ended = True
    finally:
        if pool is not None and not ended:
            await pool.close(cancel=True)
    run.agents = [{"agent": "agent", "turns": loop.turns, "stop_reason": run.stop}]
    run.agents += run.runner.rows if run.runner is not None else []
    run.agents += pool.view()["agents"] if pool is not None else []
    run.workspace = {"notebook": executor.notebook.to_dict(),
                     "surface": sorted(executor.surface), "steps": loop.memory.lines(),
                     **({"reviews": executor.supervisor.rows} if executor.supervisor else {})}
    run.paused = executor.paused
    if run.paused is None and not executor.admission.cancelled():
        run.proven = await executor.prove_all(registry=executor.registry, run_context=run.run_context,
                                              run_id=run.run_context.run_id,
                                              unsafe_on=unsafe_mode.switch_on(run.loaded))
        run.paused = executor.paused   # a sandbox refusal during the proofs
    else:
        run.proven = list(executor.leads)   # a failed environment or a cancelled run proves nothing


def _pause_row(run: _AgentRun, where: Path | str | None) -> dict | None:
    """A paused run's state saved under `where` (when given) and its result row; None
    when the run did not pause."""
    from harness.unsafe_agent import operations
    paused, executor, budgets, resume = run.paused, run.executor, run.budgets, run.resume
    if paused is None:
        return None
    state = operations.PauseState(
        cause=paused.cause, detail=paused.detail, run_id=run.run_context.run_id,
        target_url=run.target_url, mode=run.mode, model=str(getattr(run.model, "name", "")),
        limits=dataclasses.asdict(run.limits),
        spent={"turns": budgets.turns, "tokens": budgets.tokens, "sends": budgets.sends,
               "seconds": round(budgets.elapsed, 1),
               **({"review_turns": budgets.review_turns, "review_tokens": budgets.review_tokens}
                  if run.supervisor is not None else {}),
               **({"cost_usd": cost["spent_usd"]} if (cost := _cost_of(run)) else {})},
        phase=executor.phase.phase, plan=executor.plan, recon_used=executor.recon.used,
        exchanges=operations.exchanges_of(executor.traffic),
        leads=[operations.lead_claim(lead) for lead in executor.leads],
        notes=list(executor.notes), steer=executor.steer.pending(),
        waves_run=run.runner.waves_run if run.runner is not None else 0,
        workspace=run.workspace,
        resumed_from=resume.run_id if resume is not None else "")
    path = operations.save_pause(where, state) if where is not None else None
    return {"cause": paused.cause, "detail": paused.detail,
            "state_file": str(path) if path else ""}


def _evidence(run: _AgentRun, put_blob: Callable[[bytes], str] | None,
              output_dir: Path | str | None) -> list[dict]:
    """The proven leads' exchanges copied to the evidence store (default with `output_dir`:
    store.put_evidence_blob); nothing for a paused run."""
    if put_blob is None and output_dir is not None:
        from harness import store
        put_blob = store.put_evidence_blob
    if put_blob is not None and run.paused is None:
        return _copy_evidence(run.proven, run.executor.traffic, put_blob, run.executor.notes)
    return []


def _record(run: _AgentRun, output_dir: Path | str) -> None:
    """The run in the unsafe-run index and each lead's outcome for the report."""
    from harness import lead_tiers, unsafe_mode
    from harness.engagement_terms import EngagementTerms
    run_id = run.run_context.run_id
    ack = unsafe_mode.acknowledgement(EngagementTerms.from_config(run.loaded))
    unsafe_mode.record_run(output_dir, run_id=run_id, target=run.target_url,
                           ack=ack, kind="unsafe_agent")
    for lead in run.proven:
        lead_tiers.record(output_dir, lead, run_id=run_id)


def _result(run: _AgentRun, pause_row: dict | None, evidence: list[dict]) -> AgentResult:
    executor = run.executor
    return AgentResult(
        run_id=run.run_context.run_id, target=run.target.origin, mode=run.mode,
        stop_reason=run.stop, leads=run.proven, notes=list(executor.notes),
        decisions=list(executor.decisions), tool_gate_log=list(executor.tool_gate.log),
        productivity={"total": executor.productivity.total,
                      "overclaims": executor.productivity.overclaims,
                      "steps": list(executor.productivity.steps)},
        budgets=run.budgets.snapshot(), agents=run.agents,
        notebook=executor.notebook.to_dict(), paused=pause_row,
        steer=list(executor.steer.delivered), evidence=evidence,
        model_egress=_egress_of(run), model_cost=_cost_of(run),
        supervisor=executor.supervisor.view(run.budgets) if executor.supervisor else {},
        scripts=executor.scripts.kept if executor.scripts else [])


def _limits_for(limits: Any, loaded: Any, resume: Any) -> Any:
    """`limits` as a gates.Limits: kept when it is one; a mapping of budgets over the configured
    `unsafe_agent.limits` (gates.Limits.from_settings; None = those settings); a resumed run's
    saved mapping as it was."""
    from harness.unsafe_agent.gates import Limits
    if isinstance(limits, Limits):
        return limits
    return Limits.from_mapping(limits) if resume is not None else Limits.from_settings(loaded, limits)


def _shell_for(loaded: Any, target: Any, run_context: Any, notes: list[str]) -> Any:
    """The run's bash and browser tools when `unsafe_agent.shell_tools` is on
    (None when off). Each call re-checks the proof record and the sandbox; a
    problem at the start is also a note."""
    from harness import traffic_marker
    from harness.unsafe_agent import shell
    if not shell.setting_on(loaded):
        return None
    tools = shell.AgentShell(target=target, run_id=run_context.run_id,
                             marker=traffic_marker.of(run_context).pair(),
                             policy=TargetRequestPolicy.from_config(loaded))
    problem = tools.refusal()
    if problem:
        notes.append("the bash and browser tools are on but cannot run yet: " + problem)
    return tools


def _cost_of(run: _AgentRun) -> dict:
    from harness import model_cost
    return model_cost.result_of(run.run_context).get("model_cost", {})


def _egress_of(run: _AgentRun) -> dict:
    """model_egress.egress_state for the run's models: the cloud model, redaction on."""
    from harness import model_egress
    models = {"unsafe_agent": str(getattr(run.model, "name", ""))}
    if run.supervisor is not None:
        models["unsafe_agent_supervisor"] = str(getattr(run.supervisor.model, "name", ""))
    return model_egress.egress_state(run.loaded, models)


def _restore(executor: Any, runner: Any, state: Any, target: Any, active: str) -> None:
    """A paused run's progress onto a new executor: spent budget, recon steps,
    plan, unproven leads, waves run, waiting notes; the active phase only
    through the phase gate."""
    from harness.unsafe_agent import operations
    from harness.unsafe_agent.notebook import Notebook
    spent = state.spent or {}
    b = executor.budgets
    b.turns, b.tokens, b.sends = (int(spent.get("turns") or 0), int(spent.get("tokens") or 0),
                                  _spent_sends(state))
    b.review_turns = int(spent.get("review_turns") or 0)
    b.review_tokens = int(spent.get("review_tokens") or 0)
    if executor.supervisor is not None:
        executor.supervisor.restore(state.workspace.get("reviews"))
    b.started = b.clock() - float(spent.get("seconds") or 0.0)
    executor.recon.used = int(state.recon_used or 0)
    executor.plan = state.plan if isinstance(state.plan, dict) else None
    executor.leads = operations.restore_leads(target, state.leads)
    executor.notebook = Notebook.from_dict(state.workspace.get("notebook"))
    executor.surface |= {str(e) for e in state.workspace.get("surface") or ()}
    if runner is not None:
        runner.waves_run = int(state.waves_run or 0)
    for row in state.steer or ():
        if isinstance(row, dict):
            executor.steer.put(str(row.get("note") or ""), agent=str(row.get("agent") or ""))
    if state.phase == active:
        reason = executor.phase.advance()
        if reason:
            executor.notes.append("the paused run was in the active phase; " + reason)


def _copy_evidence(proven: Sequence[Any], traffic: Any, put_blob: Callable[[bytes], str],
                   notes: list[str]) -> list[dict]:
    """Copy the cited exchanges of each proven lead to the evidence store
    (content-addressed: the stored digest is the exchange's reference)."""
    rows = []
    for lead in proven:
        if not lead.proven:
            continue
        stored = []
        for ref in dict.fromkeys(r for r in (lead.baseline_ref, lead.proof_ref,
                                             lead.control_ref) if r):
            data = traffic.fetch_blob(ref)
            if data is None:
                continue
            try:
                stored.append(put_blob(data))
            except Exception as e:  # boundary: an evidence copy failure is a note, not a failed run
                notes.append(f"exchange {ref[:12]} of lead {lead.lead_id} was not copied to "
                             f"the evidence store ({type(e).__name__})")
        rows.append({"lead_id": lead.lead_id, "state": lead.state, "blobs": stored})
    return rows
