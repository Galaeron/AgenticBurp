"""Whether the model review of a run or of one analysis took place.

"No findings" says something about the target only when the agents answered. Each capture
review notes its outcome in the run's ReviewLedger (a later review of the same capture
replaces the earlier one), and `summary` turns it into the result's `model_review` block:

    status      complete | incomplete | failed (nothing was reviewed)
    exchanges   {total, reviewed, partly_reviewed, failed, unreviewed}
    agents      {run, failed}, over the agent calls of the last review of each exchange
    probes      {run, failed}, the iterative agent probes
    reason      why, in one line; "" when complete
    cause       the first error an agent reported; "" when none did

`job_status` is the status a finished investigation gets from that block. No I/O.
"""
from __future__ import annotations

COMPLETE, INCOMPLETE, FAILED = "complete", "incomplete", "failed"
_CAUSE_CAP = 300


def _short(text) -> str:
    return " ".join(str(text or "").split())[:_CAUSE_CAP]


def of_analysis(agents: int, failures: list[str], *, not_analyzed: str = "") -> dict:
    """The `review` block of one analysis: `failures` holds the error of each failed agent,
    `not_analyzed` the reason when no agent was allowed to run."""
    if not_analyzed:
        return {"status": FAILED, "agents": 0, "failed": 0, "reason": _short(not_analyzed)}
    failed = len(failures)
    status = COMPLETE if not failed else FAILED if failed >= agents else INCOMPLETE
    reason = f"{failed} of {agents} agent(s) failed: {_short(failures[0])}" if failed else ""
    return {"status": status, "agents": agents, "failed": failed, "reason": reason}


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

    def note(self, key: str, block: dict) -> None:
        self.by_key[key] = dict(block)

    def note_resumed(self, key: str) -> None:
        """A capture an earlier attempt of this run reviewed."""
        self.by_key[key] = {"status": COMPLETE, "agents": 0, "failed": 0, "reason": ""}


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


def _probe_counts(outcomes) -> tuple[int, int, str]:
    """(probes, failed ones, first error), counting each probe by its last outcome."""
    last: dict[tuple, dict] = {}
    for o in outcomes or []:
        if isinstance(o, dict) and o.get("specialty") and (o.get("stop_reason") or o.get("error")):
            last[(o.get("path"), o.get("specialty"), o.get("probe_principal"))] = o
    # A probe that raised has no principal: a later clean one of the same kind replaces it.
    clean = {(p, s) for (p, s, _), o in last.items() if not (o.get("error") or o.get("stop_reason") == "error")}
    failed = [o for (p, s, who), o in last.items()
              if (o.get("error") or o.get("stop_reason") == "error") and not (who is None and (p, s) in clean)]
    cause = next((_short(o["error"]) for o in failed if o.get("error")), "")
    return len(last), len(failed), cause


def summary(blocks, *, unreviewed: int = 0, outcomes=None) -> dict:
    """The `model_review` block over the per-exchange `blocks`, the captures left
    unreviewed and the probe `outcomes`."""
    blocks = list(blocks or [])
    by = {s: sum(1 for b in blocks if b.get("status") == s) for s in (COMPLETE, INCOMPLETE, FAILED)}
    agents = sum(int(b.get("agents") or 0) for b in blocks)
    agents_failed = sum(int(b.get("failed") or 0) for b in blocks)
    probes, probes_failed, probe_cause = _probe_counts(outcomes)
    total = len(blocks) + unreviewed
    parts = []
    if by[FAILED]:
        parts.append(f"{by[FAILED]} of {total} exchange(s) got no model review")
    if by[INCOMPLETE]:
        parts.append(f"{by[INCOMPLETE]} of {total} exchange(s) were reviewed by only some of their agents")
    if agents_failed:
        parts.append(f"{agents_failed} of {agents} agent review(s) failed")
    if unreviewed:
        parts.append(f"{unreviewed} of {total} exchange(s) were not reviewed before a limit ended the review")
    if probes_failed:
        parts.append(f"{probes_failed} of {probes} agent probe(s) failed")
    if not total:
        parts.append("no exchange was reviewed")
    cause = next((str(b["reason"]) for b in blocks if b.get("status") != COMPLETE and b.get("reason")), "") or probe_cause
    nothing_reviewed = bool(total) and not (by[COMPLETE] or by[INCOMPLETE])
    status = FAILED if nothing_reviewed and by[FAILED] else INCOMPLETE if parts else COMPLETE
    return {"status": status,
            "exchanges": {"total": total, "reviewed": by[COMPLETE], "partly_reviewed": by[INCOMPLETE],
                          "failed": by[FAILED], "unreviewed": unreviewed},
            "agents": {"run": agents, "failed": agents_failed},
            "probes": {"run": probes, "failed": probes_failed},
            "reason": "; ".join(parts), "cause": _short(cause)}


def run_summary(run_context, captured, seen, *, outcomes=None) -> dict:
    """The `model_review` block of an investigation: its ledger, the captures no review
    took (`captured` without `seen`) and its probe outcomes."""
    from harness.assessment_health import review_frontier
    ledger = ledger_of(run_context)
    if ledger is None:
        return {}   # no run to account for: nothing is claimed about the review
    blocks = ledger.by_key
    left = sum(1 for _ in review_frontier(captured, seen=set(seen or ()) | set(blocks), group_identical=True))
    return summary(blocks.values(), unreviewed=left, outcomes=outcomes)


def line(block: dict | None) -> str:
    """One sentence for a status, a report notice or a manifest; "" when complete."""
    if not isinstance(block, dict) or block.get("status") in (None, COMPLETE):
        return ""
    head = ("The model review did not take place" if block["status"] == FAILED
            else "The model review is incomplete")
    text = f"{head}: {block.get('reason') or 'no reason recorded'}."
    if block.get("cause"):
        text += f" First error: {block['cause']}"
        text += "" if text.endswith(".") else "."
    return text


def job_status(result: dict | None) -> tuple[str, str | None]:
    """(status, error) of a finished investigation: `error` when nothing was reviewed,
    `incomplete` when part was not, else `done`. A result without the block is `done`."""
    block = (result or {}).get("model_review")
    status = block.get("status") if isinstance(block, dict) else None
    if status == FAILED:
        return "error", line(block) + " Only the deterministic checks ran."
    if status == INCOMPLETE:
        return "incomplete", None
    return "done", None
