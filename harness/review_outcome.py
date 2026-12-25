"""Whether the model review of a run or of one analysis took place.

"No findings" says something about the target only when the agents answered. Each capture
review notes its outcome in the run's ReviewLedger (a later review of the same capture
replaces the earlier one), and `summary` turns it into the result's `model_review` block:

    status      complete | limited (only a limit the operator set kept part of it from being
                reviewed) | incomplete | failed (nothing was reviewed)
    exchanges   {total, reviewed, partly_reviewed, failed, unreviewed}
    agents      {run, failed}, over the agent calls of the last review of each exchange
    probes      {run, failed}, the iterative agent probes
    limits      [{setting, reason, exchanges}]: each limit that left exchanges unreviewed
    reason      why, in one line; "" when complete
    cause       the first error an agent reported; "" when none did

`job_status` is the status a finished investigation gets from that block. No I/O.
"""
from __future__ import annotations

from collections import Counter

COMPLETE, LIMITED, INCOMPLETE, FAILED = "complete", "limited", "incomplete", "failed"
_CAUSE_CAP = 300

# The settings an operator bounds a review with.
REVIEW_COUNT = "engagement.capture_review_limit"
REVIEW_SECONDS = "engagement.capture_review_seconds"
RUN_SECONDS = "engagement.investigation_seconds"
TOKENS = "effort_budget.total_tokens"
COST = "ollama.max_cost_usd"
_LIMIT_REASONS = {REVIEW_COUNT: "capture review limit", REVIEW_SECONDS: "capture review time budget",
                  RUN_SECONDS: "investigation time budget", TOKENS: "model token budget", COST: "model cost limit"}


def _short(text) -> str:
    return " ".join(str(text or "").split())[:_CAUSE_CAP]


def cost_limit_reached(run_context) -> bool:
    """Whether the run's model calls ended because `ollama.max_cost_usd` was spent. A limit
    that cannot be kept (the service tells no cost) or a refused account is not that."""
    from harness import model_cost
    stopped = (model_cost.result_of(run_context).get("model_cost") or {}).get("stopped") or ""
    return stopped.startswith("model cost limit reached")


def _names_cost_limit(error) -> bool:
    return "ModelCostLimitError" in str(error) or "model cost limit reached" in str(error)


def of_analysis(agents: int, failures: list[str], *, not_analyzed: str = "", limit: str = "",
                cost_limited: bool = False) -> dict:
    """The `review` block of one analysis: `failures` holds the error of each failed agent,
    `not_analyzed` the reason when no agent was allowed to run. `limit` names the operator's
    setting when that alone kept it from being complete: given by the caller, or the cost
    limit when the run reached it (`cost_limited`) and every failure is a call it stopped."""
    if not_analyzed:
        return {"status": FAILED, "agents": 0, "failed": 0, "reason": _short(not_analyzed), "limit": limit}
    failed = len(failures)
    status = COMPLETE if not failed else FAILED if failed >= agents else INCOMPLETE
    reason = f"{failed} of {agents} agent(s) failed: {_short(failures[0])}" if failed else ""
    return {"status": status, "agents": agents, "failed": failed, "reason": reason,
            "limit": COST if failed and cost_limited and all(map(_names_cost_limit, failures)) else ""}


def of_response(resp) -> dict:
    """An AnalysisResponse's `review` block; read from its agent reports when it has none."""
    review = getattr(resp, "review", None)
    if review is not None and review.status:
        return review.model_dump()
    reports = getattr(resp, "agent_reports", None) or []
    return of_analysis(len(reports), [str(r.raw_error) for r in reports if getattr(r, "raw_error", None)])


class ReviewLedger:
    """The last review outcome of each capture of a run, by observation key."""

    def __init__(self) -> None:
        self.by_key: dict[str, dict] = {}
        self.left: dict[str, str] = {}      # capture a stop left -> the setting behind it, "" for none
        self.time_setting = RUN_SECONDS     # the setting behind the review's current deadline

    def note(self, key: str, block: dict) -> None:
        self.by_key[key] = dict(block)

    def note_resumed(self, key: str) -> None:
        """A capture an earlier attempt of this run reviewed."""
        self.by_key[key] = {"status": COMPLETE, "agents": 0, "failed": 0, "reason": "", "limit": ""}

    def note_left(self, keys, stopped_by: str) -> None:
        """The captures (observation keys) a review call that ended by `stopped_by` left."""
        from harness import run_queue
        setting = {run_queue.LIMIT: REVIEW_COUNT, run_queue.TIME_BUDGET: self.time_setting,
                   # a review drained there had outlived its share of the investigation's time
                   run_queue.DRAIN_REASON: RUN_SECONDS}.get(stopped_by, "")
        self.left.update(dict.fromkeys(keys, setting))


def ledger_of(run_context) -> ReviewLedger | None:
    """The run's ledger, created on first use; None without a run."""
    if run_context is None:
        return None
    ledger = getattr(run_context, "review_ledger", None)
    if not isinstance(ledger, ReviewLedger):
        ledger = ReviewLedger()
        try:
            run_context.review_ledger = ledger
        except AttributeError:
            return None
    return ledger


def name_deadline(run_context, *, own: bool) -> None:
    """Which setting the deadline of the review calls that follow comes from: the review's
    own seconds (`own`) or the investigation's."""
    ledger = ledger_of(run_context)
    if ledger is not None:
        ledger.time_setting = REVIEW_SECONDS if own else RUN_SECONDS


def _probe_counts(outcomes, cost_limited: bool) -> tuple[int, int, int, str]:
    """(probes, failed ones, those only the cost limit stopped, first other error), counting
    each probe by its last outcome."""
    last: dict[tuple, dict] = {}
    for o in outcomes or []:
        if isinstance(o, dict) and o.get("specialty") and (o.get("stop_reason") or o.get("error")):
            last[(o.get("path"), o.get("specialty"), o.get("probe_principal"))] = o
    # A probe that raised has no principal: a later clean one of the same kind replaces it.
    clean = {(p, s) for (p, s, _), o in last.items() if not (o.get("error") or o.get("stop_reason") == "error")}
    failed = [o for (p, s, who), o in last.items()
              if (o.get("error") or o.get("stop_reason") == "error") and not (who is None and (p, s) in clean)]
    other = [o for o in failed if not (cost_limited and _names_cost_limit(o.get("error") or o.get("handoff_note")))]
    cause = next((_short(o["error"]) for o in other if o.get("error")), "")
    return len(last), len(failed), len(failed) - len(other), cause


def _limit_text(settings) -> str:
    names = sorted(settings)
    return (f"the limit {names[0]} was reached" if len(names) == 1
            else f"the limits {', '.join(names[:-1])} and {names[-1]} were reached")


def _failures(broken: list[dict], total: int, agents: int, unexplained: int) -> list[str]:
    """What went wrong by itself, apart from what a limit stopped: the `broken` blocks and
    the captures left without one of the operator's limits behind it."""
    lost, partly = (sum(1 for b in broken if b.get("status") == s) for s in (FAILED, INCOMPLETE))
    broken_agents = sum(int(b.get("failed") or 0) for b in broken)
    parts = []
    if lost:
        parts.append(f"{lost} of {total} exchange(s) got no model review")
    if partly:
        parts.append(f"{partly} of {total} exchange(s) were reviewed by only some of their agents")
    if broken_agents:
        parts.append(f"{broken_agents} of {agents} agent review(s) failed")
    if unexplained:
        parts.append(f"{unexplained} of {total} exchange(s) were not reviewed before the review ended")
    return parts


def summary(blocks, *, unreviewed: int = 0, limits: dict | None = None, outcomes=None,
            cost_limited: bool = False) -> dict:
    """The `model_review` block over the per-exchange `blocks`, the captures left
    unreviewed (`limits` counts those a setting of the operator left, by setting) and the
    probe `outcomes`. `cost_limited`: the run reached its cost limit."""
    blocks = list(blocks or [])
    by = {s: sum(1 for b in blocks if b.get("status") == s) for s in (COMPLETE, INCOMPLETE, FAILED)}
    total = len(blocks) + unreviewed
    agents = sum(int(b.get("agents") or 0) for b in blocks)
    agents_failed = sum(int(b.get("failed") or 0) for b in blocks)
    probes, probes_failed, probes_limited, probe_cause = _probe_counts(outcomes, cost_limited)
    stopped = {k: n for k, n in (limits or {}).items() if k and n}
    unexplained = unreviewed - sum(stopped.values())
    for b in blocks:
        if b.get("status") != COMPLETE and b.get("limit"):
            stopped[b["limit"]] = stopped.get(b["limit"], 0) + 1
    if probes_limited:
        stopped.setdefault(COST, 0)
    broken = [b for b in blocks if b.get("status") != COMPLETE and not b.get("limit")]
    parts = _failures(broken, total, agents, unexplained)
    if probes_failed > probes_limited:
        parts.append(f"{probes_failed - probes_limited} of {probes} agent probe(s) failed")
    if not total:
        parts.append("no exchange was reviewed")
    if by[COMPLETE] or by[INCOMPLETE]:
        status = INCOMPLETE if parts else LIMITED if stopped else COMPLETE
    else:
        status = FAILED if by[FAILED] else INCOMPLETE   # a limit does not excuse reviewing nothing
    if stopped:
        parts.append(f"reviewed {by[COMPLETE]} of {total}: {_limit_text(stopped)}")
    cause = next((str(b["reason"]) for b in broken if b.get("reason")), "") or probe_cause
    return {"status": status,
            "exchanges": {"total": total, "reviewed": by[COMPLETE], "partly_reviewed": by[INCOMPLETE],
                          "failed": by[FAILED], "unreviewed": unreviewed},
            "agents": {"run": agents, "failed": agents_failed},
            "probes": {"run": probes, "failed": probes_failed},
            "limits": [{"setting": k, "reason": _LIMIT_REASONS.get(k, k), "exchanges": n} for k, n in sorted(stopped.items())],
            "reason": "; ".join(parts), "cause": _short(cause)}


def run_summary(run_context, captured, seen, *, outcomes=None) -> dict:
    """The `model_review` block of an investigation: its ledger, the captures no review
    took (`captured` without `seen`) and its probe outcomes."""
    from harness.assessment_health import observation_key, review_frontier
    ledger = ledger_of(run_context)
    if ledger is None:
        return {}   # no run to account for: nothing is claimed about the review
    blocks = ledger.by_key
    left = [ledger.left.get(observation_key(ex), "")
            for ex in review_frontier(captured, seen=set(seen or ()) | set(blocks), group_identical=True)]
    return summary(blocks.values(), unreviewed=len(left), limits=Counter(left), outcomes=outcomes,
                   cost_limited=cost_limit_reached(run_context))


def line(block: dict | None) -> str:
    """One sentence for a status, a report notice or a manifest; "" when complete."""
    if not isinstance(block, dict) or block.get("status") in (None, COMPLETE):
        return ""
    head = {FAILED: "The model review did not take place",
            LIMITED: "The model review stopped at a limit"}.get(block["status"], "The model review is incomplete")
    text = f"{head}: {block.get('reason') or 'no reason recorded'}."
    if block.get("cause"):
        text += f" First error: {block['cause']}"
        text += "" if text.endswith(".") else "."
    return text


def job_status(result: dict | None) -> tuple[str, str | None]:
    """(status, error) of a finished investigation: `error` when nothing was reviewed,
    `incomplete` when part was not, else `done`, also for a review that only a limit of the
    operator stopped (the block says which). A result without the block is `done`."""
    block = (result or {}).get("model_review")
    status = block.get("status") if isinstance(block, dict) else None
    if status == FAILED:
        return "error", line(block) + " Only the deterministic checks ran."
    if status == INCOMPLETE:
        return "incomplete", None
    return "done", None
