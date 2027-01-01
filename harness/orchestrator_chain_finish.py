"""orchestrator_chain_finish.py -- Stage 6 of investigate_engagement: the follow-up passes and result assembly.

One stage of `investigate_engagement`, cut at top-level statements. The stage takes the outputs it reads as typed parameters and returns its own output
(orchestrator_chain_stages.py). Its passes (the server-error follow-up, the
retry rounds and final pass on the run queue, the coverage refresh, the final experiment
pass) and the result assembly are helpers below; the stage runs them in order."""
from __future__ import annotations

import asyncio
import time

from harness import review_outcome
from harness.orchestrator_chain_stages import (
    CoverageOut, DiscoveryOut, EngagementArgs, FinishOut, LegsOut, RoundsOut, WorklistOut, carry,
)
from harness.circuit_breaker import ollama_breaker_for
from harness.orchestrator_chain_support import guardrail_result
from harness.orchestrator_helpers import log
from harness.orchestrator_review import review_captured_exchanges


def collect_result_findings(state, base_url, projected=()) -> list[dict]:
    """The engagement result's findings: each endpoint's findings (url defaulting
    to the endpoint's path, method its method), then the experiment projection's.
    A path-only URL is resolved here, once, against the run's target origin
    (evidence.absolute_finding_url), so accounting never builds a route ":///path"."""
    from harness.evidence import absolute_finding_url
    rows = [dict(f, url=f.get("url") or ep.path, method=ep.method)
            for ep in state.endpoints.values() for f in ep.findings] + list(projected)
    return [dict(f, url=absolute_finding_url(f.get("url") or "", base_url)) if f.get("url") else f
            for f in rows]


def _cancelled(args) -> bool:
    return bool(args.run_context is not None and args.run_context.cancel.cancelled)


def _sweep_kwargs(args, disc, legs, budgets) -> dict:
    """The worklist sweep's arguments with the step budgets of one retry round."""
    set_for_run = {k: disc._worklist_kwargs[k] for k in ("workers", "steer") if k in disc._worklist_kwargs}
    return dict(**set_for_run,
                confirm_fn=legs._confirm, precondition_fn=legs._precondition,
                max_nodes=budgets["max_nodes"], step_budget=budgets["step_budget"],
                max_precondition_legs=budgets["max_precondition_legs"],
                stop_on_confirm=args.stop_on_confirm,
                scanner_overlap_appendix=disc._worklist_kwargs.get("scanner_overlap_appendix"))


def _guard_kwargs(disc) -> dict:
    """The late-hours guard for a late sweep; {} when engagement.late_hours is off."""
    return {"iterative_guard": disc._iterative_guard} if disc._iterative_guard is not None else {}


class _ServerErrorPass:
    """engagement.server_errors (harness/target_errors.py): the 5xx answers this run's
    own sends drew. A stack trace is a confirmed disclosure; a database error is an
    injection lead, and up to max_lead_confirmations leads go to the leg for their
    class with the route's captured template. Runs before and again after the retry
    rounds, for the errors their sends drew."""

    def __init__(self, orch, args, disc, legs, wl):
        self.args, self.disc, self.legs, self.wl = args, disc, legs, wl
        self.cfg = orch.settings.engagement.server_errors
        self.report: dict = {"enabled": self.cfg.enabled,
                             "findings": 0, "leads": 0, "leads_dispatched": 0,
                             "leads_confirmed": 0, "leads_not_dispatched": {}}
        self.done: dict = {}   # finding key -> confirmed, as ingested
        self.changed = 0

    def _exchange(self, method, url, lead):
        """The route's captured template as its lowest-trust reaching identity. A
        query parameter the lead names but the template lacks gets a neutral value."""
        from urllib.parse import parse_qsl, urlencode, urlsplit
        from harness import worklist_investigator
        from harness.engagement import normalize_path
        ep = self.disc.state.endpoints.get(f"{method.upper()} {normalize_path(url)}")
        if ep is None:
            return None
        node = ep.to_dict()
        reach = node.get("reachable_roles") or []
        role = min(reach, key=worklist_investigator._trust) if reach else None
        ident = next((r for r in self.args.roles if r.role == role), None)
        ex = worklist_investigator._seed_exchange(
            self.args.base_url, node, dict(getattr(ident, "headers", None) or {}), "1")
        name = lead.get("parameter_name")
        if lead.get("parameter_location") == "query" and name and name not in {
                k for k, _ in parse_qsl(urlsplit(ex.url).query, keep_blank_values=True)}:
            ex.url += ("&" if "?" in ex.url else "?") + urlencode({name: "1"})
        return ex

    def _skip_reason(self) -> str:
        args, disc = self.args, self.disc
        if self.report["leads_dispatched"] >= self.cfg.max_lead_confirmations:
            return "max_lead_confirmations"
        if _cancelled(args):
            return "cancelled"
        if (disc._investigation_deadline is not None
                and time.monotonic() >= disc._investigation_deadline):
            return "deadline"
        return ""

    async def _lead(self, method, f) -> None:
        self.report["leads"] += 1
        reason = self._skip_reason()
        exchange = None if reason else self._exchange(method, f["url"], f)
        if exchange is None:
            skipped = self.report["leads_not_dispatched"]
            reason = reason or "no_endpoint"
            skipped[reason] = skipped.get(reason, 0) + 1
            return
        self.report["leads_dispatched"] += 1
        try:
            await self.legs._confirm(f, exchange)
        except Exception as e:  # boundary: a lead stays a lead
            log.debug("server-error lead on %s: %s", f["url"], e)
        self.report["leads_confirmed"] += int(bool(f.get("confirmed")))

    async def _pass(self) -> int:
        ledger = getattr(self.args.run_context, "server_errors", None) if self.args.run_context is not None else None
        if ledger is None or not self.report["enabled"]:
            return 0
        changed = 0
        for f in ledger.findings():
            method = f.pop("method", "GET")
            key = f"{method} {f['url']} {f['vulnerability_class']}"
            if key in self.done:
                continue
            if not f.get("confirmed"):
                await self._lead(method, f)
            self.report["findings"] += 1
            self.done[key] = bool(f.get("confirmed"))
            self.disc.state.ingest_findings(f["url"], method, [f])
            self.wl.all_findings.append(dict(f, method=method))
            changed += 1
        return changed

    async def run(self) -> None:
        try:
            self.changed += await self._pass()
        except Exception as e:  # boundary: a report layer plus bounded legs -- never sink the run
            log.warning("investigate_engagement: server-error follow-up failed: %s", e)
            self.disc._errors.append({"phase": "server_errors", "error": f"{type(e).__name__}: {e}"})


class _FinalPassSteps:
    """engagement.final_pass: the steps of the run queue's final_pass phase --
    the worklist nodes a budget skipped, the drive legs never attempted, and the
    replays the per-endpoint share held ("held_replay" queue items)."""

    def __init__(self, orch, args, disc, legs, wl, cov, fin):
        self.orch, self.args, self.disc, self.legs = orch, args, disc, legs
        self.wl, self.cov, self.fin = wl, cov, fin
        self.rounds = len(disc._retry_report.get("rounds") or [])

    def steps(self) -> dict:
        return {"worklist_nodes": self.worklist_nodes, "drive_legs": self.drive_legs,
                "held_replays": self.held_replays}

    async def worklist_nodes(self, stop_at):
        from harness import run_queue, worklist_investigator
        args, disc, wl = self.args, self.disc, self.wl
        last = (disc._retry_report.get("rounds") or [None])[-1]
        by_reason = (last if last is not None
                     else (wl.worklist_summary.get("skipped_by_reason") or {}))
        left = (by_reason.get("budget_exhausted", 0) or 0) + (by_reason.get("time_budget", 0) or 0)
        unsettled = len(disc._final_ledger.outcomes) - len(disc._final_ledger.settled())
        if not left and not unsettled:
            return None
        budgets = run_queue.round_budgets(
            {"max_nodes": args.max_nodes, "step_budget": args.step_budget,
             "max_precondition_legs": disc._max_precondition_legs}, disc._retry_cfg, self.rounds + 1)
        summary: dict = {}
        outs = await worklist_investigator.investigate_worklist(
            self.legs._probe, disc.state, args.base_url, args.roles,
            **_sweep_kwargs(args, disc, self.legs, budgets), summary_out=summary, deadline=stop_at,
            **disc._final_ledger.sweep_kwargs(), **_guard_kwargs(disc))
        fresh = [o for o in outs if not o.get("resumed")]
        for o in fresh:
            o["final_pass"] = True
        wl.outcomes.extend(fresh)
        wl.all_findings.extend(f for o in fresh for f in o.get("findings_detail", []))
        skipped = summary.get("skipped_by_reason") or {}
        return {"budgets": budgets, "skipped_before": left, "ran": len(fresh),
                "settled": sum(1 for o in fresh if run_queue.is_settled(o)),
                "findings": sum(len(o.get("findings_detail") or []) for o in fresh),
                "budget_exhausted": skipped.get("budget_exhausted", 0),
                "time_budget": skipped.get("time_budget", 0)}

    async def drive_legs(self, stop_at):
        cov, orch = self.cov, self.orch
        if not cov._drive_hooks or not cov._coverage_trackers:
            return None
        tracker = cov._coverage_trackers[-1]
        if not (tracker.queued - tracker.attempted):
            return None
        used = self.fin.coverage.get("cases_driven" if cov._drive_hooks["case_mode"] else "legs_driven") or 0
        budget_left = max(0, int(orch.coverage_leg_budget) - int(used))
        if budget_left <= 0:
            return {"stopped_by": "leg budget", "dispatches": 0,
                    "queued_not_attempted": len(tracker.queued - tracker.attempted)}
        return await tracker.drive_remaining(
            cov._drive_hooks["run_leg"], case_mode=cov._drive_hooks["case_mode"], budget=budget_left,
            deadline=stop_at, field_cap=orch.coverage_parameter_field_cap)

    async def held_replays(self, stop_at):
        """The held cells, carried from the coverage phase into this one and drained in
        the order they were held. A cell held again goes back to the coverage phase
        (it is not retried in this pass); what the pass did not reach stays held."""
        cov, queue = self.cov, self.disc._queue
        held = queue.of_kind("held_replay")
        if not held or not cov._coverage_trackers:
            return None
        tracker = cov._coverage_trackers[-1]
        cells, replays = len(held), sum(i.payload["replays"] for i in held)
        for item in held:   # each (endpoint, check) held gets its share again, for this pass
            cov._drive_hooks["spent"][item.share_key] = 0.0
        counts, failure = {"ran": 0, "confirmed": 0}, []

        async def replay(item, waited):
            entry = item.payload
            cov._held_pass.update(cell=entry["cell"], entry=entry, stop_at=stop_at)
            try:
                res = await cov._run_leg_core(entry["identity"], entry["method"], entry["path"],
                                             entry["check"], entry["case_key"],
                                             remainder_only=entry["remainder_only"])
                tracker.record_held_result(entry["identity"], f"{entry['method']} {entry['path']}",
                                           entry["check"], entry["case_key"], res)
            except Exception as e:  # boundary: the error is kept in `failure` and reported by the step
                failure.append(e)
                return
            finally:
                cov._held_pass.update(cell=None, entry=None, stop_at=None)
            counts["ran"] += 1
            counts["confirmed"] += bool(res is not None and res.confirmed)

        queue.carry_over("coverage", "final_pass")
        try:
            stopped = (await queue.drain({"held_replay": replay}, phases={"final_pass"},
                                         cancelled=lambda: bool(failure) or _cancelled(self.args))
                       ).get("final_pass")
        finally:
            queue.carry_over("final_pass", "coverage")
        if failure:
            raise failure[0]
        still = queue.of_kind("held_replay")
        return {"cells": cells, "replays": replays, "cells_run": counts["ran"],
                "confirmed": counts["confirmed"], "cells_still_held": len(still),
                "replays_still_held": sum(i.payload["replays"] for i in still),
                "stopped_by": stopped if stopped in ("cancelled", "deadline") else None}


class ChainFinishMixin:
    # -- the passes ---------------------------------------------------------------
    async def _finish_retry_rounds(self, args, disc, legs, wl) -> None:
        """engagement.retry_rounds: the run queue's retry_rounds phase. Until its reserve
        before the deadline, one requeued item sweeps the worklist and reviews captures
        again with budgets grown per attempt, for the nodes and captures earlier passes
        left (harness/run_queue.py, RetryRounds). Off by default."""
        from harness import run_queue, worklist_investigator
        from harness.assessment_health import new_review_stats
        disc._instr.phases.begin("retry_rounds", budget_s=disc._budget_left(
            disc._investigation_deadline - disc._retry_cfg.reserve_seconds))

        async def _retry_sweep(budgets, deadline):
            summary: dict = {}
            outs = await worklist_investigator.investigate_worklist(
                legs._probe, disc.state, args.base_url, args.roles,
                **_sweep_kwargs(args, disc, legs, budgets), summary_out=summary, deadline=deadline,
                **disc._retry_ledger.sweep_kwargs(), **_guard_kwargs(disc))
            fresh = [o for o in outs if not o.get("resumed")]
            wl.outcomes.extend(fresh)
            wl.all_findings.extend(f for o in fresh for f in o.get("findings_detail", []))
            return fresh, summary

        async def _retry_review(budgets, deadline):
            stats = new_review_stats()
            review_outcome.name_deadline(args.run_context, own=False)   # the investigation's time only
            produced = await review_captured_exchanges(
                self, disc.state, legs._all_captured, run_context=args.run_context,
                seen=disc._reviewed_captures, errors=disc._retry_report.setdefault("errors", []),
                stats=stats, max_reviews=budgets["max_reviews"], deadline=deadline,
                **disc._review_kwargs)
            return stats["reviewed"], produced

        try:
            disc._retry_report.update(await run_queue.drain_job(disc._queue, run_queue.RetryRounds(
                disc._retry_cfg, disc._retry_ledger,
                base_budgets={"max_nodes": args.max_nodes, "step_budget": args.step_budget,
                              "max_precondition_legs": disc._max_precondition_legs,
                              "max_reviews": self.capture_review_limit},
                sweep=_retry_sweep, review=_retry_review, reviewed=disc._reviewed_captures,
                retry_after=lambda: run_queue._breaker_retry_after(args.run_context),
                handoff=self._late_hours_tripped(disc)),
                cancelled=lambda: _cancelled(args)))
        except Exception as e:  # boundary: extra rounds are a bonus -- never sink the run
            log.warning("investigate_engagement: retry rounds failed: %s", e)
            disc._errors.append({"phase": "retry_rounds", "error": f"{type(e).__name__}: {e}"})
        log.info("investigate_engagement: retry rounds -- %d round(s), stopped by %s",
                 len(disc._retry_report.get("rounds") or []), disc._retry_report.get("stopped_by"))

    @staticmethod
    def _late_hours_tripped(disc):
        """engagement.late_hours: the retry rounds' hand-off check, or None."""
        from harness import late_hours
        guard = disc._iterative_guard
        if guard is None:
            return None
        return lambda: late_hours.SKIP_UNCONFIRMED_STREAK if guard.tripped else None

    async def _finish_late_hours(self, args, disc, steps) -> None:
        """The unconfirmed streak tripped in the retry rounds: the time up to the rounds'
        stop point goes to the coverage cells the drive queued and never attempted.
        Nothing starts past that point or once cancelled."""
        guard = disc._iterative_guard
        stop_at = disc._investigation_deadline - disc._retry_cfg.reserve_seconds
        guard.handoff = {"budget_s": disc._budget_left(stop_at), "result": None, "stopped_by": None}
        if _cancelled(args):
            guard.handoff["stopped_by"] = "cancelled"
        elif time.monotonic() >= stop_at:
            guard.handoff["stopped_by"] = "deadline"
        else:
            disc._instr.phases.begin("late_hours_cells", budget_s=disc._budget_left(stop_at))
            try:
                guard.handoff["result"] = await steps.drive_legs(stop_at)
                guard.handoff["stopped_by"] = ("no_pending_cells" if guard.handoff["result"] is None
                                               else "done")
            except Exception as e:  # boundary: the hand-off is a bonus -- never sink the run
                log.warning("investigate_engagement: late-hours hand-off failed: %s", e)
                disc._errors.append({"phase": "late_hours_cells", "error": f"{type(e).__name__}: {e}"})
                guard.handoff["stopped_by"] = "error"
        log.info("investigate_engagement: late hours -- streak tripped after %s probe(s); "
                 "pending cells: %s", guard.tripped_after, guard.handoff["stopped_by"])

    async def _finish_final_pass(self, steps: _FinalPassSteps, disc) -> dict:
        """engagement.final_pass: the run queue's final_pass phase. With time left
        before the deadline (less its reserve for finalise), the work the phase budgets
        left is queued items, run in priority order (harness/run_queue.py, FinalPass).
        Every leg goes through the same dispatch, gates and caps as before; the pass
        only reuses time. Returns its report."""
        from harness import run_queue
        report = steps.fin._final_report
        disc._instr.phases.begin("final_pass", budget_s=disc._budget_left(
            disc._investigation_deadline - disc._final_cfg.reserve_seconds))
        try:
            report = await run_queue.drain_job(disc._queue, run_queue.FinalPass(
                disc._final_cfg, steps.steps()), cancelled=lambda: _cancelled(steps.args))
        except Exception as e:  # boundary: the pass is a bonus -- never sink the run
            log.warning("investigate_engagement: final pass failed: %s", e)
            disc._errors.append({"phase": "final_pass", "error": f"{type(e).__name__}: {e}"})
        for step in report.get("steps") or []:
            if step.get("error"):
                disc._errors.append({"phase": f"final_pass.{step['step']}", "error": step["error"]})
        log.info("investigate_engagement: final pass -- %d step(s), stopped by %s",
                 len(report.get("steps") or []), report.get("stopped_by"))
        return report

    def _finish_coverage_after_final_pass(self, disc, cov, coverage, report):
        """The coverage matrix with what the final pass's drive steps recorded."""
        from harness import coverage_tracker
        steps = report.get("steps") or []
        if not (coverage and cov._coverage_trackers and any(
                s.get("result") and s["step"] in ("drive_legs", "held_replays") for s in steps)):
            return coverage
        try:
            return coverage_tracker.report_after_final_pass(
                cov._coverage_trackers[-1], coverage, investigated_keys=cov.investigated_keys,
                final_pass={s["step"]: s.get("result") for s in steps})
        except Exception as e:  # boundary: coverage is a report layer -- never sink the run
            log.warning("investigate_engagement: coverage after final pass failed: %s", e)
            disc._errors.append({"phase": "coverage_refresh", "error": f"{type(e).__name__}: {e}"})
            return coverage

    def _finish_refresh_coverage(self, args, disc, cov, coverage):
        from harness import coverage_tracker
        try:
            if cov._coverage_trackers:
                return coverage_tracker.refresh_after_retry_rounds(
                    cov._coverage_trackers[-1], coverage, disc.state, args.roles,
                    investigated_keys=cov.investigated_keys)
            if not coverage.get("legs_driven"):   # the passive matrix: rebuild it
                return coverage_tracker.build_coverage(
                    disc.state, args.roles, investigated_keys=cov.investigated_keys)
        except Exception as e:  # boundary: coverage is a report layer -- never sink the run
            log.warning("investigate_engagement: coverage refresh failed: %s", e)
            disc._errors.append({"phase": "coverage_refresh", "error": f"{type(e).__name__}: {e}"})
        return coverage

    async def _finish_experiments_final(self, args, disc, legs, wl, cov):
        """AR-FP: the bounded final re-evaluation of experiment tasks over the values and
        sessions every later phase left, before proofs are projected and the dispositions
        taken. Best-effort like the experiments phase.

        R11-4b: bounded by the coverage stage's deadline AND the investigation deadline
        less the finalise reserve (engagement.final_pass.reserve_seconds, read whether the
        final pass is on or not). Once that bound has passed, the phase is recorded as
        skipped, with why; the pass then only re-evaluates and marks the READY tasks
        deferred ("stage deadline reached") -- nothing is sent."""
        bounds = [(d, why) for d, why in (
            (cov._coverage_deadline, "the coverage stage's deadline has passed"),
            (None if disc._investigation_deadline is None
             else disc._investigation_deadline - disc._final_cfg.reserve_seconds,
             "the investigation deadline less the finalise reserve "
             f"({disc._final_cfg.reserve_seconds:.0f} s) has passed")) if d is not None]
        stop_at, why = min(bounds, key=lambda b: b[0], default=(None, None))
        skipped = why if stop_at is not None and time.monotonic() >= stop_at else None
        if skipped:
            disc._instr.phases.skip("experiments_final", skipped)
        else:
            disc._instr.phases.begin("experiments_final")
            disc._instr.phases.set_budget("experiments_final", disc._budget_left(stop_at))
        result = None
        try:
            result = await self._final_experiment_pass(
                disc.state, wl._asm, args.run_context, base_url=args.base_url, captured=legs._all_captured,
                ownership=legs.ownership, deadline=stop_at)
        except Exception as e:  # boundary: error recorded in the result's errors
            log.warning("investigate_engagement: final experiment pass failed: %s", e)
            disc._errors.append({"phase": "experiments_final", "error": f"{type(e).__name__}: {e}"})
        if skipped and isinstance(result, dict):
            result["skipped"] = skipped
        return result

    def _finish_model_errors(self, disc, run_context) -> None:
        """This run's model circuit breaker OPEN at result assembly means agent calls may
        have short-circuited; model replies that did not fit the context window were
        discarded. Both use the errors -> degraded contract."""
        from harness.ollama_client import context_window_error
        try:
            if ollama_breaker_for(run_context).is_open:
                disc._errors.append({"phase": "circuit_breaker",
                                 "error": "ollama circuit breaker is OPEN: agent calls "
                                          "may have short-circuited during this engagement"})
        except Exception as e:  # boundary: logged at debug
            log.debug("investigate_engagement: circuit breaker check failed: %s", e)
        _context_error = context_window_error(self.ollama, disc._truncated_before)
        if _context_error:
            disc._errors.append(_context_error)
        from harness import model_cost
        disc._errors.extend(model_cost.errors_of(run_context))

    async def _engagement_stage_finish(self, args: EngagementArgs, disc: DiscoveryOut, legs: LegsOut, wl: WorklistOut, rounds_out: RoundsOut, cov: CoverageOut) -> dict:
        """After the drive: server-error follow-up, retry rounds, final pass, the final experiment
        pass, and result assembly (the engagement result dict is returned)."""
        fin = FinishOut()
        fin._final_report = carry(disc, '_final_report')
        fin.chains = carry(rounds_out, 'chains')
        fin.coverage = carry(cov, 'coverage')
        server_errors = _ServerErrorPass(self, args, disc, legs, wl)
        await server_errors.run()

        # The request-bound phases are over: a background capture review stops taking
        # captures (the one in flight finishes); the retry rounds review what is left.
        if wl._overlap is not None:
            await wl._overlap.drain()
            if wl._overlap.error:
                disc._errors.append({"phase": "capture_review", "error": wl._overlap.error})
            disc._journal_phase("review")

        # engagement.late_hours.unconfirmed_streak: the late hours (the retry rounds and
        # the final pass) count the agent probes that confirm nothing.
        guard = disc._iterative_guard
        if guard is not None:
            guard.start_counting()
        if disc._retry_ledger is not None:
            await self._finish_retry_rounds(args, disc, legs, wl)
            if guard is not None and guard.tripped:
                await self._finish_late_hours(
                    args, disc, _FinalPassSteps(self, args, disc, legs, wl, cov, fin))
        if disc._final_cfg.enabled and disc._final_ledger is not None:
            fin._final_report = await self._finish_final_pass(
                _FinalPassSteps(self, args, disc, legs, wl, cov, fin), disc)
            fin.coverage = self._finish_coverage_after_final_pass(disc, cov, fin.coverage, fin._final_report)
        _final_ran = bool(fin._final_report.get("steps"))
        _rounds_ran = bool(disc._retry_ledger is not None and disc._retry_report.get("rounds"))

        if _rounds_ran or wl._overlap is not None or _final_ran:
            # the server errors the rounds' (or the background review's) sends drew
            await server_errors.run()
        if args.run_context is not None and server_errors.report["enabled"]:
            server_errors.report["ledger"] = args.run_context.server_errors.report()
        # The matrix was built before the rounds and the server-error follow-up (and
        # while a background review was still running): record what they found into it.
        if fin.coverage and (server_errors.changed or wl._overlap is not None or _final_ran or _rounds_ran):
            fin.coverage = self._finish_refresh_coverage(args, disc, cov, fin.coverage)

        _experiment_final_pass = await self._finish_experiments_final(args, disc, legs, wl, cov)

        from harness.experiment import project_proofs, task_dispositions
        try:
            _experiment_projection = project_proofs(disc.state, args.run_context)
        except Exception as exc:  # boundary: error recorded in the result's errors
            disc._errors.append({"phase":"experiment_projection", "error":type(exc).__name__})
            _experiment_projection = {"cases":[{"status":"unresolved", "reason":"experiment projection unavailable"}], "findings":[]}
        fin.coverage["experiment_cases"] = _experiment_projection["cases"]
        # r5: write operations the surface named but the run never sent, with why
        # (gate policy or path guard), so they are listed rather than omitted.
        fin.coverage["withheld_operations"] = list(getattr(disc.rc, "withheld_operations", None) or [])
        _experiment_dispositions = task_dispositions(disc.state, args.run_context,
            enabled=self._experiments_config().enabled,
            max_runs=self._experiments_config().max_runs,
            planner_enabled=self._experiments_config().planner)
        disc._instr.phases.begin("finalise")
        # re-link chains over the FINAL findings set. The chain rounds linked
        # `all_findings` before the second-order and coverage phases appended confirmed
        # findings, so a chain whose second step confirmed late was missing. The set is
        # append-only, so this recompute can only ADD chains; it decides nothing itself.
        # On failure the earlier `chains` snapshot is kept.
        try:
            fin.chains = self._relink_chains(disc.state, wl.all_findings, wl._responses)
        except Exception as e:  # boundary: error recorded in the result's errors
            log.debug("investigate_engagement: final chain re-link failed: %s", e)
            disc._errors.append({"phase": "final_chain_relink", "error": f"{type(e).__name__}: {e}"})
        self._finish_model_errors(disc, args.run_context)

        health = await self._finish_health(disc, fin.coverage)
        return await asyncio.to_thread(   # the server answers others while a large result is put together
            self._finish_result, args, disc, legs, wl, rounds_out, cov, health=health, chains=fin.chains,
            coverage=fin.coverage, final_report=fin._final_report,
            server_errors=server_errors.report, projection=_experiment_projection,
            dispositions=_experiment_dispositions, experiment_final_pass=_experiment_final_pass)

    async def _finish_health(self, disc, coverage) -> dict:
        """Persist the surface, then the run's health over its coverage and errors."""
        from harness.assessment_health import assessment_health
        try:
            from harness.engagement import persist_surface
            await asyncio.to_thread(persist_surface, disc.state)
        except Exception as exc:  # boundary: error recorded in the result's errors
            disc._errors.append({"phase": "surface_persistence", "error": type(exc).__name__})
        return assessment_health(coverage, disc._errors)

    # -- the result -----------------------------------------------------------------
    def _finish_crawl_loop(self, args, disc, wl, final_report) -> dict:
        """Crawl loop: what re-crawl rounds took from the route feed, the time each
        sliced phase was granted, the review jobs, the retry rounds and final pass, and
        the run's session refresh/stale events."""
        return {
            "per_principal": disc._per_principal,
            "spa_views": getattr(disc.rc, "spa_views", None) or [],
            "form_templates": getattr(disc.rc, "form_templates", None),
            **({"hidden_inputs": disc.hidden_inputs} if disc.hidden_inputs else {}),
            "recrawl": wl._recrawl_report,
            "phase_schedule": disc._queue.report() if disc._queue.active else None,
            "review_overlap": wl._overlap.report() if wl._overlap is not None else None,
            "idle_review": wl._idle_review.report() if wl._idle_review is not None else None,
            "retry_rounds": disc._retry_report,
            "late_hours": (disc._iterative_guard.report() if disc._iterative_guard is not None
                           else {"enabled": False}),
            # The final pass over the work the phase budgets left.
            "final_pass": final_report,
            "session_events": list(getattr(args.run_context.freshness(), "events", []) or [])
                              if args.run_context is not None and hasattr(args.run_context, "freshness") else [],
        }

    def _finish_stage_budgets(self, disc, cov) -> dict:
        """Stage reservations in effect: requests withheld for the coverage drive, what
        the earlier stages spent, and the stage time bounds (0 = none)."""
        return {"coverage_request_reserve": disc._coverage_hold,
                "requests_before_coverage": cov._requests_before_coverage,
                "requests_at_end": getattr(disc._run_budget, "used", None),
                "outer_wall_seconds": None, "outer_wall_owner": "caller",
                "capture_review_seconds": self.capture_review_seconds,
                "investigation_seconds": self.investigation_seconds,
                "coverage_drive_seconds": self.coverage_drive_seconds,
                # Time the drive took over from the last sliced phase.
                "coverage_drive_rollover_seconds": round(cov._coverage_rollover, 3)}

    def _finish_result(self, args, disc, legs, wl, rounds_out, cov, *, health, chains, coverage,
                       final_report, server_errors, projection, dispositions,
                       experiment_final_pass) -> dict:
        from harness import model_cost, planted_secrets, run_focus, run_steering, source_stage
        return {
            "assessment": health,
            "findings": source_stage.name_places(collect_result_findings(disc.state, args.base_url, [
                *projection["findings"], *((legs.public_backends or {}).get("findings") or ()),
                *((legs.platform_packs or {}).get("findings") or ()),
                *((legs.outside_tools or {}).get("findings") or ()),
                *((legs.source or {}).get("findings") or ()),
                *((legs.engagement_extras or {}).get("findings") or ())]), disc.source, args.base_url),
            **wl._resume_report(),
            "summary": disc.state.summary(),
            "worklist": disc.state.result_worklist(50),
            "outcomes": wl.outcomes,
            # Eligible/investigated counts and every eligible node this run did NOT reach,
            # with why: a run is not "max coverage" while high-priority nodes were skipped.
            "worklist_summary": wl.worklist_summary,
            "chains": chains,
            "chain_rounds": rounds_out.rounds,
            "crawl_loop": {**self._finish_crawl_loop(args, disc, wl, final_report),
                           **({"public_backends": legs.public_backends["report"]} if legs.public_backends else {}),
                           **({"platform_packs": legs.platform_packs["report"]} if legs.platform_packs else {}),
                           **({"source": legs.source["report"]} if legs.source else {}),
                           **({"outside_tools": legs.outside_tools["report"]} if legs.outside_tools else {}),
                           **((legs.engagement_extras or {}).get("reports") or {})},
            # engagement.server_errors: the 5xx answers this run's own sends drew, and
            # the disclosures and injection leads followed up from them.
            "server_errors": server_errors,
            # The Application Semantic Model built this run (None when the
            # business-context pass is off).
            "application_semantic_model": wl._asm.to_dict() if wl._asm else None,
            "experiments": wl._experiments,
            "experiment_preflight": dispositions,
            "experiment_final_pass": experiment_final_pass,
            # E4: validator executions the run's registry served without running again.
            "execution_registry": disc._exec_registry.stats(),
            "coverage": coverage,
            # Checks a guardrail held back (preflight, ledger cells, refused sends).
            "guardrails": guardrail_result(disc._guardrail_preflight, coverage,
                                           legs.workflow_results, args.run_context),
            "withheld_operations": coverage.get("withheld_operations", []),
            "discovery_bounds": list(getattr(disc.rc, "discovery_bounds", None) or []),
            # E5b: each (endpoint, identity) the drive could not replay for want of a
            # request observed as that identity, once, with the checks it blocked.
            "prerequisite_blocks": sorted(cov._prerequisite_blocks.values(),
                                          key=lambda b: (b["endpoint"], b["identity"])),
            "stage_budgets": self._finish_stage_budgets(disc, cov),
            "workflows": legs.workflow_results,
            "task_graph": disc.state.graph.to_dict(),
            "ready_tasks": disc.state.pending(),
            "blocked_tasks": disc.state.blocked(),
            "auth_bypass_candidates": disc.rc.auth_bypass_candidates,
            "idor_candidates": disc.rc.idor_candidates,
            "idor_findings": disc.rc.idor_findings,
            # Operational failures are surfaced, not swallowed -- a run that
            # skipped a phase is declared degraded rather than presented as clean.
            "errors": disc._errors,
            "review_stats": disc._review_stats,
            # Which exchanges and probes the model really reviewed, and why not the rest.
            "model_review": review_outcome.run_summary(
                args.run_context, legs._all_captured, disc._reviewed_captures, outcomes=wl.outcomes),
            "degraded": bool(disc._errors) or health["status"] == "incomplete",
            **model_cost.result_of(args.run_context),
            **run_focus.result_of(args.run_context, coverage),
            **run_steering.result_of(args.run_context), **planted_secrets.result_of(args.run_context),
            **(disc._knowledge.finish(disc.state, roles=args.roles, captures=legs._all_captured, coverage=coverage)
               if disc._knowledge is not None else {}),
            **disc._instr.result_blocks(),  # instrumentation + top-level costs
        }
