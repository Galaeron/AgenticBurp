"""The one gate every unsafe-agent step goes through.

The single loop, every wave and every parallel agent call `Executor.execute`;
none of them calls a tool directly. A step is checked, in order:

  0. a paused run (an environment failure) refuses every step;
  1. the tool is known (else the three-state gate's DENY);
  2. in the wrap-up reserve only `propose_lead` and `finish` run;
  3. after the no-progress limit a send waits for an accepted re-plan;
  4. the phase: an active step in recon is refused, and inside a wave the
     phase is fixed, so `advance_phase` is refused there; only the top
     agent may start a wave (`run_wave`), so waves never nest;
  5. the recon budget, for recon steps;
  6. a dangerous tool needs the operator's confirmation, and the operator's
     approval rules may make any call need it or refuse it (ToolGate);
  7. a send is built on the pinned target and takes one send from the
     run's budget (500 by default) before it goes to the TargetTransport.
     Writes are serialized (one mutex group).

The bash and browser tools (shell.py) are active steps that run only when the
run has an AgentShell (the setting `unsafe_agent.shell_tools` and a recorded
live egress proof) and its sandbox is there now; a bash command that asks to
send writes is a CONFIRM at step 6. Their requests count against the same send
budget, through the egress proxy.

Every step is recorded in the run's TraceBook (read by `search_traces`).
Repeated transport errors (the target not answering) or a sandbox failure pause
the run (operations.EnvironmentPause) instead of spending its budget.

Leads come only from `propose_lead`, through `lead_proof.intake`, and change
state only in `prove_all`, through `lead_proof.prove`. A proof that would
replay writes asks the operator once per lead first (the same confirmation an
agent's own write needs); refused, it sends nothing and the lead stays a lead.
Model text that claims a result becomes a note.
"""
from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from harness import lead_proof, leads
from harness.unsafe_agent import http_send
from harness.unsafe_agent.gates import ACTIVE, RECON, Budgets, PhaseGate, ToolGate
from harness.unsafe_agent.operations import (SANDBOX_UNAVAILABLE, TARGET_FAILURES,
                                             TARGET_UNREACHABLE, EnvironmentPause, SteerBox,
                                             TraceBook, sandbox_unavailable)
from harness.unsafe_agent.loop_control import (AxisLedger, Growth, Productivity, Progress,
                                               ReconBudget, axes_of, check_replan)
from harness.unsafe_agent.precondition import PinnedTarget
from harness.unsafe_agent.shell import SHELL_TOOLS, AgentShell
from harness.unsafe_agent.traffic import TrafficLog

READ_TOOLS = frozenset({"search_traffic", "diff_traffic", "list_parameters", "search_traces"})
TOOLS = READ_TOOLS | SHELL_TOOLS | frozenset({"http_send", "advance_phase", "replan",
                                              "propose_lead", "run_wave", "finish"})
WRAP_UP_TOOLS = frozenset({"propose_lead", "finish"})


@dataclass(frozen=True)
class StepContext:
    """Who is stepping: the agent's name, and the phase a wave fixed (None
    outside a wave). Depth 0 is the top loop; a wave's agents are depth 1."""
    agent: str = "agent"
    fixed_phase: str | None = None
    depth: int = 0


@dataclass
class StepOutcome:
    tool: str
    result: dict
    growth: Growth = field(default_factory=Growth)
    finished: bool = False

    @property
    def refused(self) -> bool:
        return "refused" in self.result


class Executor:
    """The run's gate and its harness-owned state."""

    def __init__(self, *, target: PinnedTarget, transport: Any, traffic: TrafficLog,
                 budgets: Budgets, phase_gate: PhaseGate, tool_gate: ToolGate | None = None,
                 session_ref: str | None = None, shell: AgentShell | None = None):
        self.target = target
        self.shell = shell
        self.transport = transport
        self.traffic = traffic
        self.budgets = budgets
        self.phase = phase_gate
        self.tool_gate = tool_gate or ToolGate(known=TOOLS)
        self.session_ref = session_ref
        self.progress = Progress()
        self.productivity = Productivity()
        self.axes = AxisLedger()
        self.recon = ReconBudget(limit=budgets.limits.recon_steps)
        self.plan: dict | None = None
        self.leads: list[leads.Lead] = []
        self.notes: list[str] = []
        self.decisions: list[dict] = []
        self._write_lock = asyncio.Lock()
        self.traces = TraceBook()
        self.steer = SteerBox()
        self.paused: EnvironmentPause | None = None
        self._target_errors = 0
        # Set by the entry point in wave and parallel modes: hypotheses -> rows.
        self.wave_runner: Callable[[list[str]], Awaitable[dict]] | None = None
        for ref in traffic.refs():
            doc = traffic.get(ref) or {}
            self.progress.seed(doc.get("method") or "GET", doc.get("url") or "",
                               doc.get("response_status"), doc.get("response_body"))

    # -- the gate ------------------------------------------------------------

    async def execute(self, tool: str, args: Any, ctx: StepContext | None = None) -> StepOutcome:
        ctx = ctx or StepContext()
        args = args if isinstance(args, dict) else {}
        refusal = await self._refusal(tool, args, ctx)
        if refusal:
            outcome = StepOutcome(tool, {"refused": refusal})
            self._account(outcome, None, ctx)
        else:
            try:
                outcome = await self._run(tool, args, ctx)
            except EnvironmentPause as e:
                outcome = self._paused_by(tool, e)
            except Exception as e:  # boundary: a sandbox failure pauses the run; others re-raise
                if not sandbox_unavailable(e):
                    raise
                outcome = self._paused_by(tool, EnvironmentPause(SANDBOX_UNAVAILABLE, str(e)[:300]))
        self._decide(ctx, tool, str(outcome.result.get("refused") or ""))
        self.traces.record(ctx.agent, tool, args, outcome.result)
        return outcome

    def pause(self, cause: str, detail: str = "") -> None:
        """Pause the run (the first cause stays): every later step is refused."""
        if self.paused is None:
            self.paused = EnvironmentPause(cause, detail)

    def _paused_by(self, tool: str, e: EnvironmentPause) -> StepOutcome:
        self.pause(e.cause, e.detail)
        return StepOutcome(tool, {"refused": f"refused: the run is paused ({e.cause})"})

    async def _refusal(self, tool: str, args: dict, ctx: StepContext) -> str:
        if self.paused is not None:
            return f"refused: the run is paused ({self.paused.cause})"
        if tool not in TOOLS:
            return await self.tool_gate.decide(tool, args, agent=ctx.agent)
        if self.budgets.in_wrap_up and tool not in WRAP_UP_TOOLS:
            return ("refused: the run is in its wrap-up reserve: only propose_lead and "
                    "finish run now")
        if tool in SHELL_TOOLS:
            if self.shell is None:
                return ("refused: the bash and browser tools are off for this run "
                        "(unsafe_agent.shell_tools is false, the default)")
            reason = self.shell.refusal()
            if reason:
                return reason
        if tool == "http_send" and self.progress.needs_replan:
            return (f"refused: {self.progress.streak} steps in a row made no progress; "
                    "send a replan with at least two hypotheses first")
        phase = ctx.fixed_phase or self.phase.phase
        if tool == "advance_phase" and ctx.fixed_phase is not None:
            return "refused: the phase is fixed for the length of a wave"
        if tool == "run_wave":
            if ctx.depth > 0:
                return "refused: an agent of a wave cannot start a wave (no recursion)"
            if self.wave_runner is None:
                return "refused: this run has no waves (single mode)"
        active = (tool == "http_send" and http_send.is_active(args)) or tool in SHELL_TOOLS
        reason = self.phase.refusal(active_step=active, phase=phase)
        if reason:
            return reason
        if phase == RECON and (tool in READ_TOOLS or tool == "http_send"):
            reason = self.recon.refusal()
            if reason:
                return "refused: " + reason
        base = self.traffic.get(self.traffic.resolve(str(args.get("base_ref") or ""))) \
            if tool == "http_send" else None
        return await self.tool_gate.decide(tool, args, agent=ctx.agent,
                                           base_method=str((base or {}).get("method") or ""),
                                           base_url=str((base or {}).get("url") or ""))

    def _decide(self, ctx: StepContext, tool: str, refusal: str) -> None:
        self.decisions.append({"agent": ctx.agent, "tool": tool, "phase":
                               ctx.fixed_phase or self.phase.phase,
                               "allowed": not refusal, "reason": refusal})

    # -- the tools -----------------------------------------------------------

    async def _run(self, tool: str, args: dict, ctx: StepContext) -> StepOutcome:
        phase = ctx.fixed_phase or self.phase.phase
        if phase == RECON and (tool in READ_TOOLS or tool == "http_send"):
            self.recon.charge()
        if tool == "search_traffic":
            return self._done(tool, self.traffic.search(str(args.get("pattern") or ""),
                                                        field_name=str(args.get("field") or "")),
                              ctx)
        if tool == "search_traces":
            return self._done(tool, self.traces.search(str(args.get("pattern") or ""),
                                                       reader=ctx.agent,
                                                       agent=str(args.get("agent") or "")), ctx)
        if tool == "list_parameters":
            return self._done(tool, {"parameters": self.traffic.parameters()}, ctx)
        if tool == "diff_traffic":
            a = self.traffic.resolve(str(args.get("a") or ""))
            b = self.traffic.resolve(str(args.get("b") or ""))
            return self._done(tool, self.traffic.diff(a, b), ctx)
        if tool == "advance_phase":
            reason = self.phase.advance()
            return self._done(tool, {"refused": reason} if reason else {"phase": ACTIVE}, ctx)
        if tool == "replan":
            reason = check_replan(args, self.plan)
            if reason:
                return self._done(tool, {"refused": "refused: " + reason}, ctx)
            self.plan = {"hypotheses": list(args["hypotheses"])}
            self.progress.streak = 0
            return self._done(tool, {"accepted": True}, ctx)
        if tool == "propose_lead":
            return self._done(tool, self._propose(args), ctx)
        if tool == "run_wave":
            hypotheses = args.get("hypotheses")
            runner = self.wave_runner
            if runner is None or not isinstance(hypotheses, list) or not hypotheses:
                return self._done(tool, {"refused": "refused: run_wave takes a list of "
                                         "hypotheses, one per agent"}, ctx)
            return self._done(tool, await runner([str(h) for h in hypotheses]), ctx)
        if tool in SHELL_TOOLS and self.shell is not None:
            return self._done(tool, await self.shell.run(
                tool, args, self.budgets, agent=ctx.agent,
                writes_approved=AgentShell.wants_writes(tool, args)), ctx)
        if tool == "finish":
            outcome = self._done(tool, {"finished": True}, ctx)
            outcome.finished = True
            return outcome
        return await self._send(args, ctx)

    async def _send(self, args: dict, ctx: StepContext) -> StepOutcome:
        try:
            request, _base = http_send.build(self.target, self.traffic, args)
        except http_send.SendRefused as e:
            return self._done("http_send", {"refused": f"refused: {e}"}, ctx)
        reason = self.budgets.take_send()
        if reason:
            return self._done("http_send", {"refused": reason}, ctx)
        if request.mutating:
            async with self._write_lock:
                result = await http_send.send(self.transport, self.traffic, request,
                                              session_ref=self.session_ref)
        else:
            result = await http_send.send(self.transport, self.traffic, request,
                                          session_ref=self.session_ref)
        self._watch_target(result)
        outcome = StepOutcome("http_send", result)
        sent = [(request.method, request.url, result.get("status"),
                 (self.traffic.get(result["ref"]) or {}).get("response_body"))] \
            if result.get("ref") else []
        outcome.growth = self.progress.observe(sends=sent)
        self.axes.record(axes_of(request.method, request.url, request.headers, request.body),
                         progressed=outcome.growth.grew)
        advice = self.axes.advice()
        if advice:
            result["advice"] = advice
        return outcome

    def _watch_target(self, result: dict) -> None:
        """Count transport errors in a row (the target did not answer); at
        TARGET_FAILURES the run pauses."""
        if result.get("status") is not None:
            self._target_errors = 0
        elif result.get("refused") == "error":
            self._target_errors += 1
            if self._target_errors >= TARGET_FAILURES:
                self.pause(TARGET_UNREACHABLE,
                           f"{self._target_errors} sends in a row got no answer from "
                           f"{self.target.origin}: {str(result.get('detail') or '')[:200]}")

    def _done(self, tool: str, result: dict, ctx: StepContext) -> StepOutcome:
        outcome = StepOutcome(tool, result)
        self._account(outcome, tool, ctx)
        return outcome

    def _account(self, outcome: StepOutcome, tool: str | None, ctx: StepContext) -> None:
        """The no-progress streak counts the sends that went out (`_send`) and
        is reset by a new lead; refusals, reads, plans and phase changes leave it."""
        if outcome.tool == "propose_lead" and outcome.result.get("lead_id") \
                and not outcome.result.get("duplicate"):
            outcome.growth = self.progress.observe(new_leads=1)

    # -- leads ---------------------------------------------------------------

    def _propose(self, args: dict) -> dict:
        raw = dict(args)
        for key in ("baseline_ref", "proof_ref", "control_ref"):
            if raw.get(key):
                raw[key] = self.traffic.resolve(str(raw[key])) or str(raw[key])
        found, notes = lead_proof.intake({"leads": [raw]})
        self.notes += notes
        if not found:
            return {"refused": "refused: " + ("; ".join(notes) or "no lead recorded")}
        lead = found[0]
        if not self.target.owns(lead.url):
            self.notes.append("a lead for a URL off the pinned target was ignored")
            return {"refused": "refused: a lead must be for the pinned target"}
        if any(known.lead_id == lead.lead_id for known in self.leads):
            return {"lead_id": lead.lead_id, "duplicate": True}
        self.leads.append(lead)
        return {"lead_id": lead.lead_id, "state": lead.state,
                "note": "recorded as a lead; only the harness proof call can change its state"}

    def note_text(self, text: object, *, proposed: bool) -> None:
        """Model text: a claim of a result becomes a note, never a finding."""
        if isinstance(text, str) and text:
            self.notes += lead_proof.claim_notes(text, has_lead=proposed)

    async def proof_send(self, request: dict) -> dict:
        """lead_proof's send: the pinned host, the run's send budget, the transport."""
        reason = self.budgets.take_send()
        if reason:
            raise http_send.SendRefused(reason)
        async with self._write_lock:
            return await http_send.replay(self.transport, self.target, request,
                                          session_ref=self.session_ref)

    async def approve_proof_sends(self, lead: leads.Lead, planned: list[dict]) -> str:
        """lead_proof's approve_sends: a proof whose replay would send a write
        (a method other than GET/HEAD/OPTIONS) asks the operator once for the
        lead, through the tool gate, before anything is sent. Read-only proofs
        ask nothing."""
        writes = [r for r in planned
                  if str(r.get("method") or "GET").upper() not in http_send.SAFE_METHODS]
        if not writes:
            return ""
        return await self.tool_gate.decide_proof(
            lead_id=lead.lead_id, method=str(writes[0].get("method")),
            url=str(writes[0].get("url") or ""), sends=len(writes))

    async def prove_all(self, *, registry: Any = None, run_context: Any = None,
                        run_id: str = "", unsafe_on: bool = True) -> list[leads.Lead]:
        """Every lead after the harness proof call (lead_proof.prove).

        Proofs run in a tool_runner_sandbox.unsafe_scope: every tool they start goes
        through the egress proxy. A sandbox refusal there (which a validator reports
        as its own error result) pauses the run (sandbox_unavailable) and leaves
        every lead unproved: nothing is proved against a failed environment."""
        from harness import tool_runner_sandbox
        proven = []
        with tool_runner_sandbox.unsafe_scope() as refusals:
            for lead in self.leads:
                proven.append(await lead_proof.prove(
                    lead, registry=registry, unsafe_on=unsafe_on, send=self.proof_send,
                    fetch_blob=self.traffic.fetch_blob, run_context=run_context, run_id=run_id,
                    record_exchange=self.traffic.add, approve_sends=self.approve_proof_sends))
                if refusals:
                    self.pause(SANDBOX_UNAVAILABLE, refusals[0][:300])
                    return list(self.leads)
        self.leads = proven
        return proven
