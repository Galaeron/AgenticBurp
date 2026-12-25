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

The other tools (toolbox.SPECS: crawl, browse, fuzz, run_check, notes, coverage,
sub-agents ...) state their kind there, and pass the same steps: a kind that sends
the agent's own values needs the active phase, a reading kind is a recon step in
recon, and each of their sends goes through `transmit` or a transport that takes
a send from the same budget. A send may name an identity (identities.py); its
credentials are attached by the transport, never by the model.

In mode auto each sub-agent has its own plan and no-progress streak (`track`);
the fingerprints, endpoints, budgets, phase and leads are the run's.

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
import json
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field, replace
from typing import Any

from harness import lead_proof, leads, masked_values
from harness.unsafe_agent import http_send, toolbox
from harness.unsafe_agent.gates import ACTIVE, RECON, Budgets, PhaseGate, ToolGate
from harness.unsafe_agent.identities import Identities
from harness.unsafe_agent.notebook import Notebook
from harness.unsafe_agent.operations import (SANDBOX_UNAVAILABLE, TARGET_FAILURES,
                                             TARGET_UNREACHABLE, EnvironmentPause, SteerBox,
                                             TraceBook, sandbox_unavailable)
from harness.unsafe_agent.loop_control import (AxisLedger, Growth, Productivity, Progress,
                                               ReconBudget, axes_of, check_replan)
from harness.unsafe_agent.precondition import PinnedTarget
from harness.unsafe_agent.shell import SHELL_TOOLS, AgentShell
from harness.unsafe_agent.traffic import TrafficLog

READ_TOOLS = frozenset({"search_traffic", "diff_traffic", "list_parameters", "search_traces"})
TOOLS = READ_TOOLS | SHELL_TOOLS | frozenset(toolbox.SPECS) | frozenset({"http_send", "advance_phase", "replan",
                                              "propose_lead", "run_wave", "finish"})
WRAP_UP_TOOLS = frozenset({"propose_lead", "finish", "note", "coverage", "view_agents",
                           "wait_agents"})
# Tools whose sends are the agent's own: they wait for a re-plan after no progress.
SENDING_TOOLS = frozenset({"http_send", "fuzz"})


@dataclass(frozen=True)
class StepContext:
    """Who is stepping: the agent's name, and the phase a wave fixed (None
    outside a wave). Depth 0 is the top loop; a wave's agents are depth 1. A
    sub-agent of mode auto keeps its `own_track` of plan and progress."""
    agent: str = "agent"
    fixed_phase: str | None = None
    depth: int = 0
    own_track: bool = False


@dataclass
class Track:
    """One line of work: its plan, no-progress streak and failed axes."""
    progress: Progress = field(default_factory=Progress)
    axes: AxisLedger = field(default_factory=AxisLedger)
    plan: dict | None = None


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
                 session_ref: str | None = None, shell: AgentShell | None = None,
                 run_context: Any = None, registry: Any = None,
                 identities: Identities | None = None, run_id: str = ""):
        self.target = target
        self.shell = shell
        self.transport = transport
        self.traffic = traffic
        self.budgets = budgets
        self.phase = phase_gate
        self.tool_gate = tool_gate or ToolGate(known=TOOLS)
        self.session_ref = session_ref
        self.run_context, self.registry, self.run_id = run_context, registry, run_id
        self.identities = identities or Identities(origin=target.origin, default_ref=session_ref)
        self.notebook = Notebook()
        self.skills: dict[str, dict[str, str]] = {}   # agent -> its loaded guides
        self.surface: set[str] = set()                # endpoints found but not yet requested
        self.callbacks: dict[str, str] = {}
        self.check_lock = asyncio.Lock()
        self.pool: Any = None                         # agents.AgentPool in mode auto
        self.main = Track()
        self._tracks: dict[str, Track] = {}
        self.productivity = Productivity()
        self.recon = ReconBudget(limit=budgets.limits.recon_steps)
        self.leads: list[leads.Lead] = []
        self.notes: list[str] = []
        self.decisions: list[dict] = []
        self._write_lock = asyncio.Lock()
        self._grown: dict[str, Growth] = {}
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

    # The top agent's line of work (shared by a wave's agents).
    @property
    def progress(self) -> Progress:
        return self.main.progress

    @property
    def axes(self) -> AxisLedger:
        return self.main.axes

    @property
    def plan(self) -> dict | None:
        return self.main.plan

    @plan.setter
    def plan(self, value: dict | None) -> None:
        self.main.plan = value

    def track(self, ctx: StepContext) -> Track:
        """The line of work `ctx` steps on; the seen fingerprints and endpoints
        are the run's for every one of them."""
        if not ctx.own_track:
            return self.main
        if ctx.agent not in self._tracks:
            self._tracks[ctx.agent] = Track(Progress(fingerprints=self.progress.fingerprints,
                                                     endpoints=self.progress.endpoints))
        return self._tracks[ctx.agent]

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
        reason = self._unavailable(tool, ctx) or self._masked(tool, args)
        if reason:
            return reason
        track = self.track(ctx)
        if tool in SENDING_TOOLS and track.progress.needs_replan:
            return (f"refused: {track.progress.streak} steps in a row made no progress; "
                    "send a replan with at least two hypotheses first")
        phase = ctx.fixed_phase or self.phase.phase
        reason = self.phase.refusal(active_step=self._is_active(tool, args), phase=phase)
        if reason:
            return reason
        if phase == RECON and self._is_recon_step(tool):
            reason = self.recon.refusal()
            if reason:
                return "refused: " + reason
        base = self.traffic.get(self.traffic.resolve(str(args.get("base_ref") or ""))) \
            if tool in SENDING_TOOLS or tool == "run_check" else None
        return await self.tool_gate.decide(tool, args, agent=ctx.agent,
                                           base_method=str((base or {}).get("method") or ""),
                                           base_url=str((base or {}).get("url") or ""))

    def _unavailable(self, tool: str, ctx: StepContext) -> str:
        """Why this run or this agent does not have `tool` now, or ""."""
        if tool in SHELL_TOOLS:
            if self.shell is None:
                return ("refused: the bash and browser tools are off for this run "
                        "(unsafe_agent.shell_tools is false, the default)")
            return self.shell.refusal()
        if tool == "advance_phase" and ctx.fixed_phase is not None:
            return "refused: the phase is fixed for the length of a wave"
        if tool == "run_wave":
            if ctx.depth > 0:
                return "refused: an agent of a wave cannot start a wave (no recursion)"
            if self.wave_runner is None:
                return "refused: this run has no waves (single mode)"
        spec = toolbox.SPECS.get(tool)
        if spec is not None and spec.pool and self.pool is None:
            return "refused: this run has no sub-agents (mode auto has them)"
        return ""

    @staticmethod
    def _masked(tool: str, args: dict) -> str:
        """Why a sending tool's arguments, a shell command included, may not run: they repeat a
        placeholder. Said here so the agent learns what to do instead."""
        spec = toolbox.SPECS.get(tool)
        sends = (tool == "http_send" or tool in SHELL_TOOLS
                 or (spec is not None and spec.kind in (toolbox.RECON_SENDS, toolbox.ACTIVE_SENDS)))
        if not sends or not masked_values.proposed(json.dumps(args, default=str)):
            return ""
        return (f"refused: {masked_values.REASON}. Replay the exchange by its base_ref and leave "
                "that part as it is: the harness sends the stored value")

    @staticmethod
    def _is_active(tool: str, args: dict) -> bool:
        spec = toolbox.SPECS.get(tool)
        if spec is not None:
            return spec.kind == toolbox.ACTIVE_SENDS or spec.active(args)
        return tool in SHELL_TOOLS or (tool == "http_send" and http_send.is_active(args))

    @staticmethod
    def _is_recon_step(tool: str) -> bool:
        spec = toolbox.SPECS.get(tool)
        if spec is not None:
            return spec.kind in (toolbox.READ, toolbox.RECON_SENDS)
        return tool in READ_TOOLS or tool == "http_send"

    def _decide(self, ctx: StepContext, tool: str, refusal: str) -> None:
        self.decisions.append({"agent": ctx.agent, "tool": tool, "phase":
                               ctx.fixed_phase or self.phase.phase,
                               "allowed": not refusal, "reason": refusal})

    # -- the tools -----------------------------------------------------------

    async def _run(self, tool: str, args: dict, ctx: StepContext) -> StepOutcome:
        phase = ctx.fixed_phase or self.phase.phase
        if phase == RECON and self._is_recon_step(tool):
            self.recon.charge()
        if tool in toolbox.SPECS:
            return self._done(tool, await toolbox.SPECS[tool].run(self, args, ctx), ctx)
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
            track = self.track(ctx)
            reason = check_replan(args, track.plan)
            if reason:
                return self._done(tool, {"refused": "refused: " + reason}, ctx)
            track.plan = {"hypotheses": list(args["hypotheses"])}
            track.progress.streak = 0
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
            return self._done(tool, await self._shell(tool, args, ctx), ctx)
        if tool == "finish":
            return self._finish(ctx)
        return await self._send(args, ctx)

    def _finish(self, ctx: StepContext) -> StepOutcome:
        """Stop, unless agents this one started still work."""
        working = [a.name for a in self.pool.running(ctx.agent)] if self.pool else []
        if working:
            return self._done("finish", {"refused": "refused: your agents still work: "
                                         f"{', '.join(working)}; wait_agents first"}, ctx)
        outcome = self._done("finish", {"finished": True}, ctx)
        outcome.finished = True
        return outcome

    async def _shell(self, tool: str, args: dict, ctx: StepContext) -> dict:
        assert self.shell is not None
        result = await self.shell.run(tool, args, self.budgets, agent=ctx.agent,
                                      writes_approved=AgentShell.wants_writes(tool, args))
        docs = result.pop("recorded", None) or []
        if docs:
            result["exchanges"] = [{**self.traffic.summary(ref), "ref": ref[:12]} for ref in
                                   dict.fromkeys(self.traffic.add(doc) for doc in docs)][:40]
            self.growth_from([(d["method"], d["url"], d["response_status"], d["response_body"])
                              for d in docs], ctx)
        return result

    async def transmit(self, request: http_send.Request, identity: str = "") -> dict:
        """One send of an agent's request: a send of the budget, the run's
        transport, the identity's session; writes one at a time."""
        reason = self.budgets.take_send()
        if reason:
            return {"refused": reason}
        session = self.identities.session_ref(identity)
        if request.mutating:
            async with self._write_lock:
                result = await http_send.send(self.transport, self.traffic, request,
                                              session_ref=session,
                                              observe=self.identities.observe)
        else:
            result = await http_send.send(self.transport, self.traffic, request,
                                          session_ref=session, observe=self.identities.observe)
        self._watch_target(result)
        return result

    def growth_from(self, sends: list[tuple], ctx: StepContext) -> Growth:
        """One step's sends as progress (nothing sent leaves the streak)."""
        if not sends:
            return Growth()
        growth = self.track(ctx).progress.observe(sends=sends)
        self._grown[ctx.agent] = growth
        return growth

    async def _send(self, args: dict, ctx: StepContext) -> StepOutcome:
        try:
            request, _base = http_send.build(self.target, self.traffic, args)
            identity = self.identities.named({"identity": request.identity})
        except (http_send.SendRefused, ValueError) as e:
            return self._done("http_send", {"refused": f"refused: {e}"}, ctx)
        result = await self.transmit(replace(request, identity=identity), identity)
        if "ref" not in result and "sent" not in result:      # the budget is spent
            return self._done("http_send", result, ctx)
        outcome, track = StepOutcome("http_send", result), self.track(ctx)
        sent = [(request.method, request.url, result.get("status"),
                 (self.traffic.get(result["ref"]) or {}).get("response_body"))] \
            if result.get("ref") else []
        outcome.growth = track.progress.observe(sends=sent)
        track.axes.record(axes_of(request.method, request.url, request.headers, request.body),
                          progressed=outcome.growth.grew)
        advice = track.axes.advice()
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
        if ctx.agent in self._grown:
            outcome.growth = self._grown.pop(ctx.agent)
        if outcome.tool in ("propose_lead", "run_check") and outcome.result.get("lead_id") \
                and not outcome.result.get("duplicate"):
            outcome.growth = self.track(ctx).progress.observe(new_leads=1)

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

    def keep_lead(self, lead: leads.Lead) -> None:
        """Record a lead a coded check proved, in place of the same claim unproven."""
        self.leads = [known for known in self.leads if known.lead_id != lead.lead_id] + [lead]

    def harness_sends(self) -> int:
        """The run's sends by the harness's own checks: those the agent's tools
        did not make (each of those already took a send of the budget)."""
        labels = getattr(getattr(self.run_context, "budget", None), "by_label", None) or {}
        return sum(n for label, n in labels.items() if not label.startswith("unsafe_agent."))

    async def prove_with_checks(self, lead: leads.Lead) -> leads.Lead | None:
        """`lead` after the harness proof call limited to coded checks (no
        replay); None when the sandbox failed, which pauses the run."""
        from harness import tool_runner_sandbox
        with tool_runner_sandbox.unsafe_scope() as refusals:
            judged = await lead_proof.prove(
                lead, registry=self.registry, unsafe_on=False,
                fetch_blob=self.traffic.fetch_blob, run_context=self.run_context,
                run_id=self.run_id, record_exchange=self.traffic.add)
        if refusals:
            self.pause(SANDBOX_UNAVAILABLE, refusals[0][:300])
            return None
        return judged

    async def proof_send(self, request: dict) -> dict:
        """lead_proof's send: the pinned host, the run's send budget, the transport,
        as the identity the replayed exchange was sent as."""
        try:
            session = self.identities.session_ref(
                self.identities.named({"identity": request.get("identity")}))
        except ValueError as e:
            raise http_send.SendRefused(str(e)) from None
        reason = self.budgets.take_send()
        if reason:
            raise http_send.SendRefused(reason)
        async with self._write_lock:
            return await http_send.replay(self.transport, self.target, request,
                                          session_ref=session)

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
