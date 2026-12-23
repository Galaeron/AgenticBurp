"""coverage_tracker_gaps -- the cells a coverage pass left untested, fed back as worklist work.

A gap cell is one where the endpoint's request shape was captured for the cell's
identity, a coded leg applies and is available, the cell is still untested, and
nothing refused it (scope, a protected path, policy, budget). At the end of the
coverage pass each gap becomes one worklist item for the next sweep, through the
existing worklist path (worklist_investigator.investigate_worklist): this module
sends nothing. It picks the gaps, says why every other candidate was not fed,
records the verdicts the sweep's shape legs returned for the fed cells
(record_fed_legs), and reads each fed gap's outcome back from the matrix.

Pure and deterministic: no network, no model."""
from __future__ import annotations

from harness.coverage_model import CHECKS_BY_ID, RESULT_CELL_STATUS, CellStatus, status_word
from harness.coverage_tracker import _CONCLUSIVE, _LEG_CONFIRMATIONS, _LEG_EXECUTED

# Gaps fed per run. The feed reuses the worklist sweep, whose agent probe and
# shape-driven legs cost a few requests and up to a model call per node; 24 keeps
# the extra sweep within one default worklist sweep's precondition-leg bound
# (max_precondition_legs 24), so a run with hundreds of untested cells cannot turn
# its last phase into an unbounded one. The rest are reported as "cap".
GAP_FEED_CAP = 24

# Why a gap was not fed.
NOT_FED_SCOPE = "scope"
NOT_FED_PROTECTED = "protected_path"
NOT_FED_POLICY = "policy"
NOT_FED_BUDGET = "budget"
NOT_FED_PASSIVE = "passive_mode"
NOT_FED_CAP = "cap"
NOT_FED_TIME = "time_budget"

# Cell statuses that leave a cell untested.
_UNTESTED = frozenset({CellStatus.PENDING, CellStatus.SKIPPED, CellStatus.INCONCLUSIVE,
                       CellStatus.ERROR, CellStatus.BLOCKED})
# Readiness codes that mean no request shape is held for the cell's identity.
_NO_SHAPE_CODES = frozenset({"missing_principal", "covered_by_identity", "missing_capture",
                             "missing_object_id", "no_applicable_leg"})
# Words in a cell's or readiness reason that name a budget refusal. The drive's own
# "endpoint not reached in this run's node budget (leg available, not attempted)" is
# the gap this module exists for, so it is not one of them.
_BUDGET_WORDS = ("request budget", "budget exhausted", "budget_exhausted",
                 "endpoint_check_time_share", "run budget")


def _refusal(cell, decision: dict) -> str | None:
    """Why the cell was refused, or None when nothing refused it."""
    code = str(decision.get("reason_code") or "")
    text = f"{code} {decision.get('reason') or ''} {cell.reason or ''}".lower()
    if code == "scope_rejected" or "out of scope" in text or "outside the owning run scope" in text:
        return NOT_FED_SCOPE
    if "protected" in text or "path guard" in text or "path_guard" in text:
        return NOT_FED_PROTECTED
    if any(word in text for word in _BUDGET_WORDS):
        return NOT_FED_BUDGET
    if decision.get("status") == "policy_denied" or cell.status == CellStatus.BLOCKED:
        return NOT_FED_POLICY
    return None


def _candidate(tracker, key, cell) -> bool:
    """The cell is untested, its shape captured, and a coded leg applies and is available."""
    ident, ep_key, check_id = key
    if cell.status not in _UNTESTED or key in tracker.credited:
        return False
    check = CHECKS_BY_ID.get(check_id)
    if check is None or check.confirmation not in _LEG_CONFIRMATIONS:
        return False
    if tracker.driveable is not None and check.confirmation not in tracker.driveable:
        return False
    if ep_key not in tracker.endpoints or tracker._lacks_capture(key, cell):
        return False
    decision = tracker.readiness.get(key) or {}
    if decision.get("reason_code") in _NO_SHAPE_CODES:
        return False
    # A leg the registry reports unsupported or disabled does not apply, except the
    # active switch: that leg applies and is held back by passive mode.
    return decision.get("status") not in {"unsupported", "disabled"} or (
        decision.get("reason_code") == "active_disabled")


def select_gaps(tracker, *, active: bool, budget_left: int | None = None,
                already_fed: set | None = None, cap: int = GAP_FEED_CAP) -> dict:
    """The gaps to feed and the ones not fed, with the reason.

    `active` is the run's active-validation switch: off, every gap stays a reported
    gap (passive mode sends nothing new). `budget_left` is the run's remaining request
    budget (None: unbounded); at 0 every gap is refused as budget. `already_fed` holds
    the cell keys fed earlier in this run: they are not fed again or listed. Returns
    {"fed": [cell...], "not_fed": [cell + reason...], "already_fed": n}."""
    already_fed = already_fed if already_fed is not None else set()
    fed: list[dict] = []
    not_fed: list[dict] = []
    repeats = 0
    for key in sorted(tracker.matrix.cells(), key=lambda k: (k[1], k[2], k[0])):
        cell = tracker.matrix.get(*key)
        if cell is None or not _candidate(tracker, key, cell):
            continue
        if key in already_fed:
            repeats += 1
            continue
        ident, ep_key, check_id = key
        entry = {"identity": ident, "endpoint": ep_key, "check": check_id,
                 "status": cell.status.value}
        decision = tracker.readiness.get(key) or {}
        reason = _refusal(cell, decision)
        if reason is None and budget_left is not None and budget_left <= 0:
            reason = NOT_FED_BUDGET
        if reason is None and (not active or decision.get("reason_code") == "active_disabled"):
            reason = NOT_FED_PASSIVE
        if reason is None and len(fed) >= cap:
            reason = NOT_FED_CAP
        if reason is None:
            fed.append(entry)
        else:
            not_fed.append(dict(entry, reason=reason))
    return {"fed": fed, "not_fed": not_fed, "already_fed": repeats}


def deferred(fed: list[dict], reason: str) -> list[dict]:
    """Gaps picked for the feed that the run could not start (e.g. its deadline had
    passed), as not-fed entries with `reason`."""
    return [dict(g, reason=reason) for g in fed]


def endpoints_of(gaps: list[dict]) -> set[str]:
    """The "METHOD path" keys the fed gaps name: the sweep's node filter."""
    return {g["endpoint"] for g in gaps}


# A fed cell's verdict when its shape leg ran more than once: the strongest wins.
_VERDICT_RANK = (CellStatus.CONFIRMED, CellStatus.DETECTED, CellStatus.NOT_DETECTED,
                 CellStatus.CONTROLLED_NEGATIVE)


def _leg_status(run: dict) -> CellStatus:
    """The cell status one leg verdict ({"status", "confirmed"}) stands for. A status
    word that confirms without the confirmed flag is inconclusive, never a confirmation."""
    status = RESULT_CELL_STATUS.get(status_word(run.get("status") or ""), CellStatus.INCONCLUSIVE)
    if run.get("confirmed"):
        return CellStatus.CONFIRMED
    return CellStatus.INCONCLUSIVE if status == CellStatus.CONFIRMED else status


def _runs_for(gap: dict, legs: list[dict]) -> list[dict]:
    """The leg runs the sweep made on the gap's endpoint as the gap's identity (any
    identity for a check whose verdict does not depend on the caller)."""
    check = CHECKS_BY_ID.get(gap["check"])
    any_caller = bool(getattr(check, "caller_independent", False))
    return [run for entry in legs or []
            if entry.get("endpoint") == gap["endpoint"]
            and (any_caller or entry.get("principal") == gap["identity"])
            for run in entry.get("runs") or []]


def record_fed_legs(tracker, fed: list[dict], legs: list[dict]) -> int:
    """Record into the matrix what the sweep's shape legs (`legs`, the sweep's leg log:
    {"endpoint", "principal", "runs": [{"leg", "status", "confirmed", "reason"}]})
    returned for each fed cell. Only a run of the cell's own confirmation leg is a
    verdict: a clean one marks the cell not_detected, a confirming one confirmed. A
    refused send ("blocked") or a failed one ("error") keeps the cell untested, as
    blocked/error with the reason. Each fed gap gets `leg_reason` when no verdict was
    recorded. Only fed cells are written; returns the cells changed."""
    changed = 0
    for g in fed:
        check = CHECKS_BY_ID.get(g["check"])
        cell = tracker.matrix.get(g["identity"], g["endpoint"], g["check"])
        if check is None or cell is None:
            continue
        runs = _runs_for(g, legs)
        verdicts = [r for r in runs if r.get("leg") == check.confirmation]
        failures = [r for r in runs if r.get("status") in ("blocked", "error")]
        if verdicts:
            ranked = sorted(verdicts, key=lambda r: (
                _VERDICT_RANK.index(_leg_status(r)) if _leg_status(r) in _VERDICT_RANK
                else len(_VERDICT_RANK)))
            best = ranked[0]
            status = _leg_status(best)
            reason = (f"gap feed: {check.confirmation} leg "
                      f"{best.get('status') or 'returned no status'}: {best.get('reason') or ''}").strip(": ")
        elif failures:
            first = failures[0]
            status = CellStatus.BLOCKED if first["status"] == "blocked" else CellStatus.ERROR
            reason = (f"gap feed: leg send {'refused' if status == CellStatus.BLOCKED else 'failed'}: "
                      f"{first.get('reason') or ''}").strip(": ")
        else:
            g["leg_reason"] = (f"no {check.confirmation} leg ran on this endpoint for this identity"
                               if runs else "")
            continue
        tracker.matrix.record(g["identity"], g["endpoint"], g["check"], status=status,
                              reason=reason[:180], validator=check.confirmation,
                              executed=bool(verdicts) and status in _LEG_EXECUTED)
        if status not in _CONCLUSIVE:
            g["leg_reason"] = reason[:180]
        changed += 1
    return changed


def fed_outcomes(tracker, fed: list[dict], sweep_outcomes: list[dict], skipped: list[dict]) -> list[dict]:
    """Each fed gap with its outcome: "tested" (the cell now holds a conclusive verdict)
    or "still_untested" (with `reason`), and what the worklist did with its endpoint
    ("investigated", a skip reason, or "not_reached")."""
    by_path: dict[str, str] = {}
    for s in skipped or []:
        by_path.setdefault(f"{s.get('method', 'GET')} {s.get('path')}", str(s.get("reason")))
    ran = {o.get("path") for o in sweep_outcomes or [] if not o.get("error")}
    errored = {o.get("path") for o in sweep_outcomes or [] if o.get("error")}
    out = []
    for g in fed:
        cell = tracker.matrix.get(g["identity"], g["endpoint"], g["check"])
        path = g["endpoint"].split(" ", 1)[-1]
        node = ("investigated" if path in ran else "error" if path in errored
                else by_path.get(g["endpoint"], "not_reached"))
        tested = cell is not None and cell.status in _CONCLUSIVE
        entry = {k: v for k, v in g.items() if k != "leg_reason"}
        entry.update(outcome="tested" if tested else "still_untested",
                     status_after=cell.status.value if cell is not None else None, worklist=node)
        if not tested:
            entry["reason"] = g.get("leg_reason") or (
                f"worklist {node}" if node != "investigated" else "no leg verdict for this cell")
        out.append(entry)
    return out


def report(cap: int, fed: list[dict], not_fed: list[dict], already_fed: int) -> dict:
    """The coverage section's gap_feedback entry."""
    by_reason: dict[str, int] = {}
    for g in not_fed:
        by_reason[g["reason"]] = by_reason.get(g["reason"], 0) + 1
    return {"cap": cap, "fed": fed, "not_fed": not_fed, "not_fed_by_reason": by_reason,
            "already_fed": already_fed,
            "still_untested": sum(1 for g in fed if g.get("outcome") == "still_untested")}
