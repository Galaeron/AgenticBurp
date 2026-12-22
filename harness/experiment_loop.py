"""The steps of experiment's run loop: running READY experiment tasks and feeding each
outcome back into the task graph.

experiment.run_experiment_loop is the entry point and delegates here. This module
reads experiment's names through the module (`ex.X`) at call time, so a patch of
`harness.experiment.<name>` reaches these steps."""
from __future__ import annotations

import time

from harness import experiment as ex
from harness import task_graph


async def run_loop(state, run_context, *, ledger, expectations, sessions, max_runs,
                   planner=None, asm=None, base_url: str = "", hypothesis_ids=None,
                   deadline: float | None = None) -> dict:
    """experiment.run_experiment_loop's body (see its docstring)."""
    asm = asm if asm is not None else getattr(state, "semantic_model", None)
    counts = {"accepted": 0, "rejected": 0, "calls": 0, "errors": 0}
    if asm is None:
        return {"completed": [], "failed": [], "blocked": {}, "deferred": [], "runs": 0,
                "planner": counts, "skipped": "no application semantic model"}
    loop = _ExperimentLoop(state, run_context, asm, counts, ledger=ledger, max_runs=max_runs,
                           planner=planner, hypothesis_ids=hypothesis_ids, deadline=deadline)
    loop.ctx = {"expectations": expectations or [], "sessions": ex._carry(sessions),
                "base_url": base_url, "id_pointers": {}, "run_context": run_context}
    await loop.open()
    while loop.may_run():
        task = loop.next_task()
        if task is None:
            break
        await loop.attempt(task)
    return loop.report()


class _ExperimentLoop:
    """One loop: its planner counts, the tasks asked about, and the entries reported."""

    def __init__(self, state, run_context, asm, counts: dict, *, ledger, max_runs, planner,
                 hypothesis_ids, deadline) -> None:
        self.state, self.run_context, self.asm, self.counts = state, run_context, asm, counts
        self.ledger, self.max_runs, self.planner = ledger, max_runs, planner
        self.hypothesis_ids, self.deadline = hypothesis_ids, deadline
        self.completed: list = []
        self.failed: list = []
        self.runs = 0
        self.ctx: dict = {}
        self.asked: set = set()

    async def open(self) -> None:
        """The first evaluation, and one planner consultation unless the run is cancelled."""
        ex._replan(self.state, self.asm, self.ctx)
        if self.run_context.cancel.cancelled:
            self.planner = None
        await self._consult()

    async def _consult(self) -> None:
        if await ex._consult_planner(self.state, self.planner, self.asm, self.ctx, self.counts,
                                     self.asked, self.hypothesis_ids):
            ex._replan(self.state, self.asm, self.ctx)

    def past_deadline(self) -> bool:
        return self.deadline is not None and time.monotonic() >= self.deadline

    def may_run(self) -> bool:
        return (self.runs < self.max_runs and not self.run_context.cancel.cancelled
                and not self.past_deadline())

    def next_task(self):
        selected = {t.id for t in ex.selected_experiment_tasks(self.state, self.hypothesis_ids)}
        return next((t for t in self.state.graph.ready_by_value()
                     if t.kind == "experiment" and t.id in selected), None)

    def _plan(self, task):
        if task.meta.get("kind") in ex.BROWSER_KINDS:
            return ex.translate_browser(task.meta.get("hypothesis_id"), self.asm, self.run_context)
        return ex.translate_cross_account(task, self.asm, self.ctx["expectations"], self.ctx["sessions"],
                                          self.state.observed_values, base_url=self.ctx["base_url"],
                                          id_pointers=self.ctx["id_pointers"])

    async def attempt(self, task) -> None:
        """Run one READY task, or park it BLOCKED on what is no longer there."""
        state, run_context = self.state, self.run_context
        plan = self._plan(task)
        if not plan.ready:
            # What made it ready is gone (a session left, a value was withdrawn): park it.
            task.needs = "; ".join(plan.missing)
            task.meta.update(missing=list(plan.missing), unblock=plan.unblock)
            state.graph.mark(task.id, task_graph.BLOCKED)
            return
        missing_authority = ex.preflight_authority(plan.experiment, run_context)
        if missing_authority:
            task.needs = missing_authority
            task.meta['missing'] = [missing_authority]
            task.meta['readiness'] = {'status':'needs_prerequisite','reason':missing_authority}
            state.graph.mark(task.id, task_graph.BLOCKED)
            return
        applicability = ex.experiment_applicability(plan.experiment, run_context, state.observed_values)
        run_context.experiment_runs += 1  # reserve before I/O; failures/cancellation still consume the bound
        try:
            done = await ex.run_experiment(plan.experiment, run_context, ledger=self.ledger,
                                           values=state.observed_values)
        except Exception as exc:
            task.meta['applicability'] = applicability
            task.meta['reason'] = 'experiment attempt failed: '+type(exc).__name__
            task.meta['readiness'] = {'status':'inconclusive','reason':task.meta['reason']}
            state.graph.mark(task.id,task_graph.FAILED)
            raise
        self.runs += 1
        self._record(task, plan, done, applicability)
        # New observations: values for later experiments (never logged), then the
        # re-evaluation that turns a satisfied BLOCKED experiment into a READY one.
        for name, value in done.values.items():
            state.observed_values[name] = value
            ex._resolve_value_needs(state, name)
        ex._replan(state, self.asm, self.ctx)
        await self._consult()

    def _record(self, task, plan, done, applicability) -> None:
        """The attempt's proof, outcome and artifacts on the task, its new status, and
        its report entry; the outcome on every chain hypothesis that waits on it."""
        state = self.state
        art = {"baseline": done.proof.baseline_artifact_id, "attack": done.proof.attack_artifact_id,
               "control": (done.proof.control_artifact_ids or ("",))[0]}
        attempt_ids = task.meta.setdefault("attempt_ids", [])
        if task.evidence_ref and task.evidence_ref != task.source and task.evidence_ref not in attempt_ids:
            attempt_ids.append(task.evidence_ref)
        if done.proof.proof_id not in attempt_ids:
            attempt_ids.append(done.proof.proof_id)
        task.evidence_ref = done.proof.proof_id
        task.meta["applicability"] = applicability
        task.meta["readiness"] = {"status": "ready", "reason": "attempt executed"}
        task.meta.update(outcome=done.outcome, artifacts=art, reason=done.reason,
                         workflow=ex._mask_workflow(done.workflow), cleanup=done.cleanup,
                         proof_verdict=done.proof.verdict.value)
        succeeded = done.outcome in (ex.NEGATIVE, ex.CONFIRMED)
        if done.needs_tag:
            task.needs = ex.MISSING_TAG
            task.meta.update(missing=[ex.MISSING_TAG], awaiting_tag=True,
                             unblock={"object": plan.object_name, "extractions": [],
                                      "values": [], "hard": True})
            state.graph.mark(task.id, task_graph.BLOCKED)
        else:
            state.graph.mark(task.id, task_graph.DONE if succeeded else task_graph.FAILED)
        entry = {"task_id": task.id, "experiment_id": plan.experiment_id,
                 "hypothesis_id": plan.hypothesis_id, "outcome": done.outcome,
                 "reason": done.reason, "proof_id": done.proof.proof_id,
                 "verdict": done.proof.verdict.value, "case_id": done.case.case_id,
                 "artifacts": art, "cleanup": done.cleanup}
        if not done.needs_tag:      # a task blocked on the tag is reported under "blocked"
            (self.completed if succeeded else self.failed).append(entry)
        for dependent in state.graph.tasks.values():
            if dependent.kind == "chain-hypothesis" and dependent.meta.get("experiment") == task.id:
                dependent.meta["experiment_outcome"] = done.outcome

    def report(self) -> dict:
        state = self.state
        stopped_by = ('owning run cancelled' if self.run_context.cancel.cancelled else
                      'experiment max_runs exhausted' if self.runs >= self.max_runs else
                      ex.STAGE_DEADLINE if self.past_deadline() else
                      'no ready selected experiment; prerequisites or selection remain')
        return {"stopped_by": stopped_by, "completed": self.completed, "failed": self.failed,
                "blocked": {t.id: list(t.meta.get("missing") or [t.needs])
                            for t in ex.experiment_tasks(state) if t.status == task_graph.BLOCKED},
                "deferred": [t.id for t in ex.experiment_tasks(state) if t.status == task_graph.READY],
                "runs": self.runs, "planner": self.counts}


# --- the verdict -----------------------------------------------------------------


def judge(result, owner_marker: str | None = None, *, match_object: bool = False,
          marker_key: str = "id", owner_tag: str = ""):
    """experiment.judge's body (see its docstring)."""
    judging = _Judging(result)
    stop = (judging.check_baseline(owner_marker, match_object) or judging.check_control()
            or judging.check_attack_sent())
    return stop or judging.attack_verdict(match_object, marker_key, owner_tag)


class _Judging:
    """One verdict: the steps by id, their statuses and their cited artifacts; the
    owner's marker and object once the baseline step has established them."""

    def __init__(self, result) -> None:
        self.result = result
        steps = {s.step_id: s for s in result.steps}
        self.steps = steps
        self.statuses = {n: getattr(steps.get(n), "status_code", None)
                         for n in (ex.BASELINE, ex.ATTACK, ex.CONTROL)}
        self.artifacts = {n: (steps[n].artifact_id or "") if n in steps and steps[n].status == ex.StepStatus.PASSED
                          else "" for n in (ex.BASELINE, ex.ATTACK, ex.CONTROL)}
        self.expected = ""
        self.owner_object = None

    def inconclusive(self, reason: str, needs_tag: bool = False):
        return ex.Judgement(ex.INCONCLUSIVE, reason, self.statuses, self.artifacts, needs_tag)

    def passed(self, name: str) -> bool:
        step = self.steps.get(name)
        return step is not None and step.status == ex.StepStatus.PASSED

    def check_baseline(self, owner_marker, match_object):
        """Inconclusive unless the owner's read completed with a 2xx carrying the marker
        (and, with `match_object`, an object at the marker's parent)."""
        steps, statuses = self.steps, self.statuses
        if not self.passed(ex.BASELINE):
            stopped = next((s for s in self.result.steps if s.status in (
                ex.StepStatus.BLOCKED, ex.StepStatus.FAILED, ex.StepStatus.CANCELLED)), None)
            why = f"{stopped.step_id}: {stopped.reason}" if stopped else "no step ran"
            return self.inconclusive(f"baseline did not complete ({why})")
        if not ex._is_2xx(statuses[ex.BASELINE]):
            return self.inconclusive(f"baseline read as the owner returned HTTP {statuses[ex.BASELINE]}, not 2xx")
        seen = steps[ex.BASELINE].extracted.get(ex._OWNER_MARKER, "")
        expected = seen if owner_marker is None else owner_marker
        if not expected:
            return self.inconclusive("the owner's marker is unknown: the baseline response does not carry it")
        if seen != expected:
            return self.inconclusive("baseline response lacks the owner's object id/marker")
        self.expected = expected
        self.owner_object = (ex._parse_object(steps[ex.BASELINE].extracted.get(ex._OWNER_OBJECT, ""))
                             if match_object else None)
        if match_object and self.owner_object is None:
            return self.inconclusive("baseline response carries no object at the marker's parent")
        return None

    def check_control(self):
        """Inconclusive unless the other principal's own read worked and its marker differs."""
        if not self.passed(ex.CONTROL) or not ex._is_2xx(self.statuses[ex.CONTROL]):
            return self.inconclusive(
                f"control read of the other principal's own object returned HTTP {self.statuses[ex.CONTROL]}, "
                f"not 2xx: its session or the endpoint is not shown to work")
        if self.steps[ex.CONTROL].extracted.get(ex._CONTROL_MARKER, "") == self.expected:
            return self.inconclusive("the marker does not distinguish the owner's object from the other "
                                     "principal's own object", needs_tag=True)
        return None

    def check_attack_sent(self):
        if not self.passed(ex.ATTACK):
            return self.inconclusive("the attack read did not complete")
        if len({v for v in self.artifacts.values() if v}) < 3:
            return self.inconclusive("baseline, attack and control exchanges are not three distinct artifacts")
        return None

    def attack_verdict(self, match_object, marker_key, owner_tag):
        """NEGATIVE on a denial, CONFIRMED on a 2xx carrying the owner's marker (and object)."""
        steps, attack = self.steps, self.statuses[ex.ATTACK]
        if attack in ex._DENIED:
            return ex.Judgement(ex.NEGATIVE, f"attack read denied with HTTP {attack}; baseline and control "
                                             f"were 2xx", self.statuses, self.artifacts)
        if not ex._is_2xx(attack):
            return self.inconclusive(f"attack returned HTTP {attack}: neither a denial nor an access")
        if steps[ex.ATTACK].extracted.get(ex._ATTACK_MARKER, "") != self.expected:
            return self.inconclusive(f"attack returned HTTP {attack} without the owner's marker: not a "
                                     f"demonstrated crossing")
        if match_object:
            owner_object = self.owner_object
            distinctive = ex._distinctive(
                owner_object,
                ex._parse_object(steps[ex.CONTROL].extracted.get(ex._CONTROL_OBJECT, "")),
                marker_key, owner_tag)
            if not distinctive:
                return self.inconclusive(
                    "the owner's object has no distinctive content to compare (only its id, "
                    "volatile or trivial values, or nothing that differs from the other "
                    "principal's own object)", needs_tag=True)
            if not ex._object_matches(
                    owner_object, ex._parse_object(steps[ex.ATTACK].extracted.get(ex._ATTACK_OBJECT, "")),
                    ex._required_leaves(owner_object, distinctive, owner_tag)):
                return self.inconclusive(
                    "the attack response carries the id but not the owner's object")
        return ex.Judgement(ex.CONFIRMED, f"attack read returned HTTP {attack} carrying the owner's "
                                          f"marker", self.statuses, self.artifacts)
