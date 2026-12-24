"""Workflow misuse on declared workflows (workflow-misuse-20261201, WSTG-BUSL-06, CWE-841).

A declared workflow (`engagement.declared_workflows`) that carries a `misuse` block is
run as variants that skip, repeat or switch the principal of the steps the operator
named. Nothing is guessed: only the named steps are touched, and a verdict rests on the
operator's own oracle -- an `end_state` read (a GET with assertions that hold only when
the flow completed for THAT object) or a counter read (a GET plus a JSON pointer to a
number, or to an array whose length is the count). A 2xx on a variant step alone is a
lead at most.

Order, per workflow (each case is its own run of the flow, so every variant works on a
fresh object; extracted values are never carried from one case to another):

1. Positive control: the declared flow run normally; `end_state` must hold for the
   object it created.
2. Prefix control: the same flow stopped just before its final step; `end_state` must
   NOT hold for that object. If either control fails the leg is unavailable for the
   workflow (the report says which control), never a negative.
3. Variants:
   skip    every step except one `skippable` step (later steps keep only the values
           still available). Confirmed when `end_state` holds. Held: the final step is
           refused, or `end_state` does not hold.
   repeat  after a normal run, the `once` step is sent again. The counter is read
           before the step, after the normal run and after the repeat; the first send
           must move it (else the counter does not measure the step). Confirmed when
           the repeat moved it again. Held: the repeat is refused and, or, the counter
           did not move.
   switch  the flow as its own principal up to an `owner_bound` step, that step sent
           with `alternate_session_ref` on the same object, then the rest as the owner.
           Confirmed when the alternate's attempt was accepted and `end_state` (read as
           the owner, its declared session) holds. Held: the attempt is refused and
           `end_state` does not hold. For a step that is not the final one, the flow
           without that step must not reach `end_state` (the skip shape, run as a
           control), else the switch cannot be judged.

   Before a skip or switch is confirmed, `end_state` is read a second time (owner answer
   2026-12-02, q14; Strix's "still present on a later read"): the re-read is sent only
   when the first read held, and the variant confirms only when both reads hold. A state
   gone (or unreadable) on the second read is inconclusive, with that reason. The
   re-read is one more GET per such case (not a write, so the ceiling below is
   unchanged; it counts against the run's request budget).
   Declared impact (q13, widened 2026-12-24): the block's optional `impact` maps a step id
   to `payment`, `refund` or `privilege`; a confirmed skip, repeat or switch of that step
   says so, and its CVSS proof fact scores C:L/I:H (7.1 for an authenticated principal).

Gates, all checked before the first send of a workflow: `validators.workflow_misuse.
enabled` (false by default), `validators.active_enabled`, `validators.allow_mutating_
replay`, and an explicit `validators.mutating_ceiling_by_check.workflow_misuse` that pays
for the writes of one case (its steps and cleanup steps; the ceiling is per case). Every
send goes through the workflow engine and so the run's TargetTransport, as capability
`workflow_misuse`. The workflow's own cleanup steps run after every case (the engine
registers and runs them, and records each in the change log with run_changes); a case
whose objects could not be cleaned names them `LEFT IN PLACE`.
"""
from __future__ import annotations

import json
import logging
import secrets
from dataclasses import dataclass, field, replace
from typing import Any

from harness import guardrails
from harness.models import Finding, HttpExchange
from harness.workflow_engine import (
    MISUSE_IMPACTS, Extractor, ExtractorKind, StepStatus, Workflow, WorkflowResult, WorkflowStep,
    bind_template, execute_workflow, workflow_from_dict,
)
from . import effects as fx
from .base import Validator, ValidationResult

log = logging.getLogger(__name__)

LEG = "workflow_misuse"
FINDING_CLASS = "workflow_circumvention"
CWE = "CWE-841"
_READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_END = "__end_state"
_END_AGAIN = "__end_state_reread"
_COUNTER_BEFORE, _COUNTER_AFTER, _COUNTER_REPEAT = (
    "__wm_counter_before", "__wm_counter_after", "__wm_counter_repeat")

CONFIRMED, HELD, LEAD, INCONCLUSIVE, NOT_RUN = (
    "confirmed", "held", "lead", "inconclusive", "not_run")


# -- small readers -----------------------------------------------------------------------


def writes_of(steps) -> int:
    """The mutating sends a case can make: its non-read steps, cleanup included."""
    return sum(1 for s in steps if (s.method or "GET").upper() not in _READ_METHODS)


def _step(result: WorkflowResult | None, step_id: str):
    if result is None:
        return None
    return next((s for s in reversed(result.steps) if s.step_id == step_id), None)


def _is_2xx(sr) -> bool:
    return sr is not None and sr.status_code is not None and 200 <= sr.status_code < 300


def accepted(sr) -> bool:
    """Sent, answered 2xx, and every declared assertion and extraction held."""
    return sr is not None and sr.executed and sr.status == StepStatus.PASSED and _is_2xx(sr)


def refused(sr) -> bool:
    """Sent and answered, but not accepted (a non-2xx, a failed assertion, a missing
    extraction): the server did not let the step through."""
    return sr is not None and sr.executed and sr.status_code is not None and not accepted(sr)


def end_state_of(sr) -> str:
    """'holds' (the read passed its assertions), 'absent' (the read was answered and its
    assertions did not hold), or 'unknown' (not sent, a session expiry, an error)."""
    if sr is None or not sr.executed or sr.status_code is None:
        return "unknown"
    if sr.status == StepStatus.PASSED:
        return "holds"
    if sr.status == StepStatus.FAILED and sr.status_code != 401:
        return "absent"
    return "unknown"


def counter_value(raw) -> float | None:
    """A counter read's value: a number, or the length of a JSON array."""
    if raw is None:
        return None
    try:
        return float(raw)
    except (TypeError, ValueError):
        pass
    try:
        parsed = json.loads(raw)
    except (TypeError, ValueError):
        return None
    if isinstance(parsed, list):
        return float(len(parsed))
    if isinstance(parsed, (int, float)) and not isinstance(parsed, bool):
        return float(parsed)
    return None


def _num(v: float | None) -> str:
    if v is None:
        return "?"
    return str(int(v)) if float(v).is_integer() else str(v)


def _objects(values: dict) -> str:
    named = [f"{k}={v}" for k, v in sorted((values or {}).items()) if not k.startswith("__")]
    return ", ".join(named) if named else "the flow's objects"


# -- records -----------------------------------------------------------------------------


@dataclass
class CaseRecord:
    """One run of a shaped flow (a control or a variant)."""
    label: str
    case_ref: str = ""
    sends: int = 0
    writes: int = 0
    left_in_place: list[str] = field(default_factory=list)
    note: str = ""
    result: WorkflowResult | None = None

    def to_dict(self) -> dict:
        return {"label": self.label, "case_ref": self.case_ref, "sends": self.sends,
                "writes": self.writes, "left_in_place": list(self.left_in_place),
                "note": self.note,
                "cleanup_completed": list(self.result.cleanup_completed) if self.result else []}


@dataclass
class Verdict:
    kind: str           # skip | repeat | switch
    step_id: str
    verdict: str        # confirmed | held | lead | inconclusive | not_run
    summary: str
    result: ValidationResult
    method: str = ""
    url: str = ""
    session_ref: str = ""

    def to_dict(self) -> dict:
        return {"kind": self.kind, "step_id": self.step_id, "verdict": self.verdict,
                "summary": self.summary, "method": self.method, "url": self.url,
                "control_outcome": self.result.control_outcome}


@dataclass
class MisuseReport:
    workflow_id: str
    available: bool = False
    reason: str = ""
    cases: list[CaseRecord] = field(default_factory=list)
    verdicts: list[Verdict] = field(default_factory=list)
    guardrail: dict | None = None    # G2a: the first guardrail that held the block or a case

    @property
    def sends(self) -> int:
        return sum(c.sends for c in self.cases)

    @property
    def writes(self) -> int:
        return sum(c.writes for c in self.cases)

    def to_dict(self) -> dict:
        return {"workflow_id": self.workflow_id, "leg": LEG, "available": self.available,
                "reason": self.reason, "sends": self.sends, "writes": self.writes,
                "cases": [c.to_dict() for c in self.cases],
                "verdicts": [v.to_dict() for v in self.verdicts], "guardrail": self.guardrail}


# -- gates -------------------------------------------------------------------------------


def enabled_in(config: dict | None) -> bool:
    cfg = ((config or {}).get("validators", {}) or {}).get(LEG, {}) or {}
    return cfg.get("enabled", False) is True


def gate_refusal(run_context, enabled: bool) -> str:
    """Why nothing may be sent for a misuse block ("" when every gate is open)."""
    if not enabled:
        return "validators.workflow_misuse.enabled is off"
    if run_context is None:
        return "it needs the run's transport and registered sessions"
    gate = run_context.gate.config
    if not gate.active_enabled:
        return "validators.active_enabled is off"
    if not gate.allow_mutating_replay:
        return "validators.allow_mutating_replay is off (every flow writes)"
    if LEG not in (gate.mutating_ceiling_by_check or {}):
        return ("it needs an explicit validators.mutating_ceiling_by_check.workflow_misuse "
                "(the writes of one case: its steps and cleanup steps)")
    return ""


def gate_guardrail(run_context, enabled: bool) -> dict | None:
    """G2a: the guardrail behind gate_refusal (None when it names none)."""
    gate = getattr(getattr(run_context, "gate", None), "config", None)
    g = (guardrails.make("check_disabled", check=LEG) if not enabled else
         None if gate is None else
         guardrails.make("active_disabled") if not gate.active_enabled else
         guardrails.make("mutating_replay_off") if not gate.allow_mutating_replay else
         guardrails.make("ceiling_missing", check=LEG, required=1)
         if LEG not in (gate.mutating_ceiling_by_check or {}) else None)
    return g.to_dict() if g else None


def _note(run_context, workflow: Workflow, guardrail: dict | None, reason: str) -> None:
    """G2a: a misuse block or case a guardrail held, in the run's handoff."""
    if guardrail and run_context is not None:
        from harness import run_changes
        first = workflow.steps[0] if workflow.steps else None
        run_changes.note_guardrail(run_context, method=getattr(first, "method", "POST"),
                                   url=getattr(first, "url_template", ""), capability=LEG,
                                   guardrail=guardrail, reason=reason)


# -- the runner --------------------------------------------------------------------------


class _Runner:
    def __init__(self, workflow: Workflow, run_context):
        self.wf = workflow
        self.misuse: Any = workflow.misuse   # the leg runs only workflows that declare one
        self.ctx = run_context
        self.normal = [s for s in workflow.steps if not s.cleanup]
        self.cleanup = [s for s in workflow.steps if s.cleanup]
        self.final = self.normal[-1]
        self.report = MisuseReport(workflow.id)
        self.ceiling = run_context.gate.mutating_headroom(None, LEG)[2]
        self.skip_verdicts: dict[str, Verdict] = {}

    # shapes -----------------------------------------------------------------------------

    def _cleanups(self, present: set[str]) -> list[WorkflowStep]:
        return [replace(c, prerequisites=tuple(p for p in c.prerequisites if p in present))
                for c in self.cleanup]

    def _end(self) -> WorkflowStep:
        return replace(self.misuse.end_state, id=_END, prerequisites=())

    def _end_again(self) -> WorkflowStep:
        """The second end_state read: sent only when the first one held."""
        return replace(self.misuse.end_state, id=_END_AGAIN, prerequisites=(_END,))

    def _reread(self, r, kind: str, step_id: str) -> str:
        """Why the second end_state read does not confirm ("" when it held again)."""
        again = end_state_of(_step(r, _END_AGAIN))
        if again == "holds":
            return ""
        return (f"{LEG} {kind} {step_id}: end_state held on the first read but "
                + ("was gone on a second read" if again == "absent"
                   else "the second read gave no answer")
                + ", so the end state is not shown to have persisted")

    def _with_cleanup(self, steps: list[WorkflowStep]) -> list[WorkflowStep]:
        return steps + self._cleanups({s.id for s in steps})

    def shape_normal(self) -> list[WorkflowStep]:
        return self._with_cleanup(list(self.normal) + [self._end()])

    def shape_prefix(self) -> list[WorkflowStep]:
        return self._with_cleanup(list(self.normal[:-1]) + [self._end()])

    def shape_skip(self, step_id: str) -> list[WorkflowStep]:
        skipped = next(s for s in self.normal if s.id == step_id)
        kept = []
        for s in self.normal:
            if s.id == step_id:
                continue
            prereqs: list[str] = []
            for p in s.prerequisites:
                for q in (skipped.prerequisites if p == step_id else (p,)):
                    if q not in prereqs:
                        prereqs.append(q)
            kept.append(replace(s, prerequisites=tuple(prereqs)))
        return self._with_cleanup(kept + [self._end(), self._end_again()])

    def _counter_step(self, once, step_id: str) -> WorkflowStep:
        owner = next(s for s in self.normal if s.id == once.step_id)
        return WorkflowStep(
            id=step_id, method="GET", url_template=once.counter.url_template,
            session_ref=once.counter.session_ref or owner.session_ref,
            extractors=(Extractor(step_id, ExtractorKind.JSON_POINTER, once.counter.json_pointer),))

    def shape_repeat(self, once) -> list[WorkflowStep]:
        idx = next(i for i, s in enumerate(self.normal) if s.id == once.step_id)
        target = self.normal[idx]
        again = replace(target, id=f"{target.id}__repeat", prerequisites=(target.id,),
                        extractors=())
        steps = (list(self.normal[:idx]) + [self._counter_step(once, _COUNTER_BEFORE)]
                 + list(self.normal[idx:]) + [self._counter_step(once, _COUNTER_AFTER), again,
                                              self._counter_step(once, _COUNTER_REPEAT)])
        return self._with_cleanup(steps)

    def shape_switch(self, step_id: str) -> list[WorkflowStep]:
        steps = [replace(s, session_ref=self.misuse.alternate_session_ref)
                 if s.id == step_id else s for s in self.normal]
        return self._with_cleanup(steps + [self._end(), self._end_again()])

    # running ----------------------------------------------------------------------------

    async def run_case(self, label: str, steps: list[WorkflowStep]) -> CaseRecord:
        record = CaseRecord(label)
        need = writes_of(steps)
        if need > self.ceiling:
            record.note = (f"not run: the case makes up to {need} writes and "
                           f"mutating_ceiling_by_check.workflow_misuse is {self.ceiling}")
            held = guardrails.make("ceiling_too_low", check=LEG, required=need).to_dict()
            self.report.guardrail = self.report.guardrail or held
            _note(self.ctx, self.wf, held, record.note)
            self.report.cases.append(record)
            return record
        record.case_ref = f"{LEG}:{self.wf.id}:{label}:{secrets.token_hex(4)}"
        shaped = Workflow(f"{self.wf.id}:misuse:{label}", tuple(steps), self.wf.version,
                          self.wf.invariant)
        by_id = {s.id: s for s in steps}
        result = await execute_workflow(shaped, self.ctx, capability=LEG,
                                        case_ref=record.case_ref)
        record.result = result
        written = []
        for sr in result.steps:
            if not sr.executed:
                continue
            record.sends += 1
            step = by_id.get(sr.step_id)
            if step is not None and (step.method or "GET").upper() not in _READ_METHODS:
                record.writes += 1
                if not step.cleanup and _is_2xx(sr):
                    written.append(sr.artifact_id)
        self._name_residue(record, written)
        self.report.cases.append(record)
        return record

    def _name_residue(self, record: CaseRecord, written: list[str]) -> None:
        result = record.result
        if not written or result is None:
            return
        objects = _objects(result.values)
        if not self.cleanup:
            record.left_in_place.append(f"{objects}: LEFT IN PLACE (the workflow declares "
                                        f"no cleanup step)")
        else:
            missing = [c.id for c in self.cleanup if c.id not in result.cleanup_completed]
            if missing and not result.cleanup_completed:
                record.left_in_place.append(
                    f"{objects}: LEFT IN PLACE (cleanup {', '.join(missing)} did not complete)")
        if record.left_in_place and not result.cleanup_registered:
            # A cleanup the engine ran records its own restore; this names the rest.
            from harness import run_changes
            try:
                run_changes.mark_restore(self.ctx, written, ok=False,
                                         detail=f"{LEG} {record.label}: " + record.left_in_place[0])
            except Exception:  # boundary: handoff bookkeeping; never decides a result
                log.debug("workflow_misuse: mark_restore failed", exc_info=True)

    # verdicts ---------------------------------------------------------------------------

    def _result(self, kind: str, step_id: str, verdict: str, summary: str, *,
                attack=None, baseline=None, controls=()) -> ValidationResult:
        status = {CONFIRMED: "confirmed", HELD: "not_confirmed", LEAD: "not_confirmed",
                  INCONCLUSIVE: "not_confirmed"}.get(verdict, "skipped")
        res = ValidationResult(LEG, status, FINDING_CLASS, summary=summary,
                               
                               confidence=0.9 if verdict == CONFIRMED else 0.3,
                               evidence=summary)
        res.mechanism_classes = (FINDING_CLASS,)
        if verdict == HELD:
            res.control_outcome = "control_held"
        elif verdict == INCONCLUSIVE:
            res.control_outcome = "inconclusive"
        elif verdict == NOT_RUN:
            res.control_outcome = "not_run"
        if verdict != CONFIRMED:
            res.limitation = summary[:400]
        res.with_artifacts(baseline=baseline, attack=attack, controls=controls)
        return res

    def _verdict(self, kind, step, verdict, summary, *, attack=None, baseline=None,
                 controls=(), values=None, session_ref="", at=None) -> Verdict:
        # `at`: the step the finding is filed on (a skip's is the final step, which let
        # the flow through); the variant's own step otherwise.
        at = at or step
        url = bind_template(at.url_template, values or {})[0] if at is not None else ""
        v = Verdict(kind, step.id if step is not None else "", verdict, summary,
                    self._result(kind, step.id if step else "", verdict, summary,
                                 attack=attack, baseline=baseline, controls=controls),
                    method=(at.method if at is not None else ""), url=url,
                    session_ref=session_ref or (at.session_ref if at is not None else ""))
        self.report.verdicts.append(v)
        return v

    def _not_run(self, kind, step, record: CaseRecord, why: str = "") -> Verdict:
        return self._verdict(kind, step, NOT_RUN, f"{LEG} {kind} {step.id}: "
                             + (why or record.note or "not run"))

    async def controls(self) -> bool:
        wf, final = self.wf.id, self.final.id
        normal = await self.run_case("control_normal", self.shape_normal())
        if normal.result is None:
            self.report.reason = f"positive control {normal.note}"
            return False
        blocked = next((s for s in normal.result.steps if s.step_id in {x.id for x in self.normal}
                        and s.status != StepStatus.PASSED), None)
        if blocked is not None:
            self.report.reason = (f"positive control failed: the normal flow did not complete "
                                  f"(step {blocked.step_id}: {blocked.status.value} "
                                  f"{blocked.reason})".rstrip())
            return False
        state = end_state_of(_step(normal.result, _END))
        if state != "holds":
            self.report.reason = (f"positive control failed: end_state did not hold after the "
                                  f"normal flow of workflow {wf!r} ({state})")
            return False
        self.baseline_end = _step(normal.result, _END).artifact_id
        prefix = await self.run_case("control_prefix", self.shape_prefix())
        if prefix.result is None:
            self.report.reason = f"prefix control {prefix.note}"
            return False
        stopped = next((s for s in prefix.result.steps if s.step_id in {x.id for x in self.normal}
                        and s.status != StepStatus.PASSED), None)
        if stopped is not None:
            self.report.reason = (f"prefix control failed: the flow before {final!r} did not "
                                  f"complete (step {stopped.step_id}: {stopped.status.value})")
            return False
        state = end_state_of(_step(prefix.result, _END))
        if state == "holds":
            self.report.reason = (f"prefix control failed: end_state already holds before the "
                                  f"final step {final!r}, so it does not tell a completed flow "
                                  f"from an interrupted one")
            return False
        if state != "absent":
            self.report.reason = (f"prefix control failed: end_state could not be read after "
                                  f"the flow stopped before {final!r}")
            return False
        self.prefix_end = _step(prefix.result, _END).artifact_id
        return True

    async def skip(self, step_id: str, *, as_control: bool = False) -> Verdict:
        step = next(s for s in self.normal if s.id == step_id)
        record = await self.run_case(f"{'switch_control' if as_control else 'skip'}_{step_id}",
                                     self.shape_skip(step_id))
        if record.result is None:
            return self._not_run("skip", step, record)
        r = record.result
        final, end = _step(r, self.final.id), _step(r, _END)
        state = end_state_of(end)
        later = [s for s in r.steps if s.step_id in {x.id for x in self.normal}]
        wf, fid = self.wf.id, self.final.id
        art = dict(attack=getattr(final, "artifact_id", ""), baseline=self.baseline_end,
                   controls=(self.prefix_end, getattr(end, "artifact_id", ""),
                             getattr(_step(r, _END_AGAIN), "artifact_id", "")),
                   values=r.values, at=self.final)
        left = (" " + " ".join(record.left_in_place)) if record.left_in_place else ""
        if final is None or not final.executed:
            stopper = next((s for s in later if refused(s)), None)
            if stopper is not None:
                return self._verdict("skip", step, HELD, (
                    f"{LEG} skip {step_id}: without '{step_id}' the server refused step "
                    f"'{stopper.step_id}' (HTTP {stopper.status_code}); the final step "
                    f"'{fid}' was never reached.{left}"), **art)
            return self._verdict("skip", step, INCONCLUSIVE, (
                f"{LEG} skip {step_id}: the final step '{fid}' could not be sent without "
                f"'{step_id}' ({getattr(final, 'reason', 'not sent')}).{left}"), **art)
        if refused(final):
            if state == "holds":
                return self._verdict("skip", step, INCONCLUSIVE, (
                    f"{LEG} skip {step_id}: the final step '{fid}' was refused (HTTP "
                    f"{final.status_code}) yet end_state holds.{left}"), **art)
            return self._verdict("skip", step, HELD, (
                f"{LEG} skip {step_id}: the final step '{fid}' was refused without "
                f"'{step_id}' (HTTP {final.status_code}) and end_state does not hold.{left}"), **art)
        if state == "holds":
            gone = self._reread(r, "skip", step_id)
            if gone:
                return self._verdict("skip", step, INCONCLUSIVE, (
                    f"{gone} (the final step '{fid}' answered HTTP {final.status_code} "
                    f"without '{step_id}').{left}"), **art)
            return self._verdict("skip", step, CONFIRMED, (
                f"Workflow circumvention confirmed: skipping the prerequisite step '{step_id}' "
                f"of workflow '{wf}' still reached the end state for {_objects(r.values)}: the "
                f"final step '{fid}' answered HTTP {final.status_code} and the end-state read "
                f"held; the normal flow reached it and the flow stopped before '{fid}' did "
                f"not ({CWE}). A second end-state read held too."
                f"{self._impact('skipped', step_id)}{left}"), **art)
        if state == "absent":
            return self._verdict("skip", step, HELD, (
                f"{LEG} skip {step_id}: the final step '{fid}' answered HTTP "
                f"{final.status_code} without '{step_id}', but end_state does not hold.{left}"),
                **art)
        return self._verdict("skip", step, LEAD, (
            f"{LEG} skip {step_id}: the final step '{fid}' answered HTTP {final.status_code} "
            f"without '{step_id}', but the end-state read gave no answer; a 2xx alone is a "
            f"lead.{left}"), **art)

    def _impact(self, action: str, step_id: str) -> str:
        """The clause a confirmation adds when the operator declares the step's impact."""
        kind = self.misuse.impact_of(step_id)
        return (f" The operator declares the {action} step '{step_id}' {MISUSE_IMPACTS[kind]} "
                f"(misuse impact: {kind})." if kind else "")

    async def repeat(self, once) -> Verdict:
        step = next(s for s in self.normal if s.id == once.step_id)
        record = await self.run_case(f"repeat_{step.id}", self.shape_repeat(once))
        if record.result is None:
            return self._not_run("repeat", step, record)
        r = record.result
        sid, wf = step.id, self.wf.id
        left = (" " + " ".join(record.left_in_place)) if record.left_in_place else ""
        before, after, again_c = (counter_value(r.values.get(k))
                                  for k in (_COUNTER_BEFORE, _COUNTER_AFTER, _COUNTER_REPEAT))
        again = _step(r, f"{sid}__repeat")
        art = dict(attack=getattr(again, "artifact_id", ""),
                   baseline=getattr(_step(r, _COUNTER_AFTER), "artifact_id", ""),
                   controls=(getattr(_step(r, _COUNTER_BEFORE), "artifact_id", ""),
                             getattr(_step(r, _COUNTER_REPEAT), "artifact_id", "")),
                   values=r.values)
        incomplete = next((s for s in r.steps if s.step_id in {x.id for x in self.normal}
                           and s.status != StepStatus.PASSED), None)
        if incomplete is not None:
            return self._verdict("repeat", step, INCONCLUSIVE, (
                f"{LEG} repeat {sid}: the normal run did not complete (step "
                f"{incomplete.step_id}: {incomplete.status.value}).{left}"), **art)
        if before is None or after is None:
            return self._verdict("repeat", step, INCONCLUSIVE, (
                f"{LEG} repeat {sid}: the counter {once.counter.json_pointer} could not be "
                f"read as a number or an array.{left}"), **art)
        if after == before:
            return self._verdict("repeat", step, INCONCLUSIVE, (
                f"{LEG} repeat {sid}: the counter stayed at {_num(before)} on the first send, "
                f"so it does not measure this step's effect.{left}"), **art)
        if again is None or not again.executed:
            return self._verdict("repeat", step, INCONCLUSIVE, (
                f"{LEG} repeat {sid}: the repeat was not sent.{left}"), **art)
        moved = again_c is not None and again_c != after and (again_c - after) * (after - before) > 0
        if again_c is None:
            return self._verdict("repeat", step, LEAD, (
                f"{LEG} repeat {sid}: the repeat answered HTTP {again.status_code} but the "
                f"counter could not be read afterwards.{left}"), **art)
        if refused(again):
            if moved:
                return self._verdict("repeat", step, LEAD, (
                    f"{LEG} repeat {sid}: the repeat was refused (HTTP {again.status_code}) "
                    f"but the counter moved {_num(after)}->{_num(again_c)}.{left}"), **art)
            return self._verdict("repeat", step, HELD, (
                f"{LEG} repeat {sid}: the repeat was refused (HTTP {again.status_code}) and "
                f"the counter stayed at {_num(after)}.{left}"), **art)
        if moved:
            return self._verdict("repeat", step, CONFIRMED, (
                f"Workflow circumvention confirmed: the once-only step '{sid}' of workflow "
                f"'{wf}' took effect twice for {_objects(r.values)}: the counter "
                f"{once.counter.json_pointer} moved {_num(before)}->{_num(after)} on the first "
                f"send and {_num(after)}->{_num(again_c)} on the repeat (HTTP "
                f"{again.status_code}) ({CWE}).{self._impact('repeated', sid)}{left}"), **art)
        return self._verdict("repeat", step, HELD, (
            f"{LEG} repeat {sid}: the repeat answered HTTP {again.status_code} but the counter "
            f"stayed at {_num(after)}.{left}"), **art)

    async def switch(self, step_id: str) -> Verdict:
        step = next(s for s in self.normal if s.id == step_id)
        alt = self.misuse.alternate_session_ref
        if step_id != self.final.id:
            control = self.skip_verdicts.get(step_id) or await self.skip(step_id, as_control=True)
            if control.verdict != HELD:
                return self._verdict("switch", step, INCONCLUSIVE, (
                    f"{LEG} switch {step_id}: the flow without '{step_id}' did not stay short of "
                    f"end_state ({control.verdict}), so end_state cannot show who performed "
                    f"it."), session_ref=alt)
        record = await self.run_case(f"switch_{step_id}", self.shape_switch(step_id))
        if record.result is None:
            return self._not_run("switch", step, record)
        r = record.result
        wf, owner = self.wf.id, self.misuse.end_state.session_ref
        left = (" " + " ".join(record.left_in_place)) if record.left_in_place else ""
        attempt, end = _step(r, step_id), _step(r, _END)
        state = end_state_of(end)
        art = dict(attack=getattr(attempt, "artifact_id", ""), baseline=self.baseline_end,
                   controls=(self.prefix_end, getattr(end, "artifact_id", ""),
                             getattr(_step(r, _END_AGAIN), "artifact_id", "")),
                   values=r.values, session_ref=alt)
        if attempt is None or not attempt.executed:
            return self._verdict("switch", step, INCONCLUSIVE, (
                f"{LEG} switch {step_id}: the step was not sent as '{alt}' "
                f"({getattr(attempt, 'reason', 'not sent')}).{left}"), **art)
        if refused(attempt):
            if state == "absent":
                return self._verdict("switch", step, HELD, (
                    f"{LEG} switch {step_id}: '{alt}' was refused (HTTP {attempt.status_code}) "
                    f"and end_state does not hold.{left}"), **art)
            return self._verdict("switch", step, INCONCLUSIVE, (
                f"{LEG} switch {step_id}: '{alt}' was refused (HTTP {attempt.status_code}) "
                f"but end_state is {state}.{left}"), **art)
        if state == "holds":
            gone = self._reread(r, "switch", step_id)
            if gone:
                return self._verdict("switch", step, INCONCLUSIVE, (
                    f"{gone} ('{alt}' got HTTP {attempt.status_code}).{left}"), **art)
            return self._verdict("switch", step, CONFIRMED, (
                f"Workflow circumvention confirmed: another principal ('{alt}') performed the "
                f"owner-bound step '{step_id}' of workflow '{wf}' on {_objects(r.values)} "
                f"(HTTP {attempt.status_code}) and the end-state read as '{owner}' held "
                f"({CWE}). A second end-state read held too."
                f"{self._impact('switched', step_id)}{left}"), **art)
        return self._verdict("switch", step, LEAD, (
            f"{LEG} switch {step_id}: '{alt}' got HTTP {attempt.status_code} but end_state is "
            f"{state}; a 2xx alone is a lead.{left}"), **art)

    async def run(self) -> MisuseReport:
        if not await self.controls():
            return self.report
        self.report.available = True
        for step_id in self.misuse.skippable:
            self.skip_verdicts[step_id] = await self.skip(step_id)
        for once in self.misuse.once:
            await self.repeat(once)
        for step_id in self.misuse.owner_bound:
            await self.switch(step_id)
        return self.report


async def run_workflow_misuse(workflow: Workflow, run_context, *, enabled: bool) -> MisuseReport:
    """Run one declared workflow's misuse block. Sends nothing when the workflow has no
    misuse block or a gate is closed."""
    report = MisuseReport(workflow.id)
    if workflow.misuse is None:
        report.reason = "no misuse block"
        return report
    why = gate_refusal(run_context, enabled)
    if why:
        report.reason = f"not run: {why}; nothing was sent"
        report.guardrail = gate_guardrail(run_context, enabled)
        _note(run_context, workflow, report.guardrail, report.reason)
        return report
    return await _Runner(workflow, run_context).run()


async def run_declared_misuse(declarations, run_context, config: dict | None) -> list[MisuseReport]:
    """The misuse reports of every declared workflow that carries a misuse block."""
    reports = []
    enabled = enabled_in(config)
    for declaration in declarations or []:
        workflow = (declaration if isinstance(declaration, Workflow)
                    else workflow_from_dict(declaration))
        if workflow.misuse is None:
            continue
        reports.append(await run_workflow_misuse(workflow, run_context, enabled=enabled))
    return reports


_ACTION = {"skip": "left out", "repeat": "sent twice", "switch": "sent as another principal"}


def finding_records(report: MisuseReport):
    """(finding dict, ValidationResult, HttpExchange) for each confirmed or lead verdict.
    Class and identity are the harness's: the class is FINDING_CLASS whatever any model
    said, and the location is the variant's own step."""
    for v in report.verdicts:
        if v.verdict not in (CONFIRMED, LEAD) or not v.url:
            continue
        finding = {"vulnerability_class": FINDING_CLASS,
                   "severity": "high" if v.verdict == CONFIRMED else "medium",
                   "confidence": v.result.confidence, "summary": v.summary,
                   "evidence": "", "basis": "derived", "url": v.url,
                   "validator": LEG, "identity": v.session_ref,
                   "suggested_test": (f"Replay workflow '{report.workflow_id}' with step "
                                      f"'{v.step_id}' {_ACTION[v.kind]} and read the end "
                                      f"state back.")}
        yield finding, v.result, HttpExchange(url=v.url, method=v.method or "POST")


class WorkflowMisuseValidator(Validator):
    """Registry entry for the leg. It runs only from engagement.declared_workflows misuse
    blocks (run_declared_misuse, called by the engagement's legs stage), never on a
    captured exchange: a model-labelled finding is not a workflow declaration."""
    name = LEG
    finding_classes = {FINDING_CLASS}
    active = True
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS})
    mechanism_version = "1"

    def __init__(self, *, allowed_hosts=None, run_context=None):
        self.allowed_hosts = list(allowed_hosts or [])
        self.run_context = run_context

    def applies(self, finding: Finding, exchange: HttpExchange) -> bool:
        return False

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        res = ValidationResult(LEG, "skipped", finding.vulnerability_class,
                               summary=f"{LEG}: runs only from a declared workflow's misuse "
                                       f"block; nothing was sent")
        res.limitation = res.summary
        return res
