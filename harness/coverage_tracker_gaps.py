"""coverage_tracker_gaps -- the cells a coverage pass left untested, fed back as worklist work.

A gap cell is one where the endpoint's request shape was captured for the cell's
identity, a coded leg applies and is available, the cell is still untested, and
nothing refused it (scope, a protected path, policy, budget). At the end of the
coverage pass each gap becomes one worklist item for the next sweep, through the
existing worklist path (worklist_investigator.investigate_worklist): this module
sends nothing. It picks the gaps, says why every other candidate was not fed, and
reads each fed gap's outcome back from the matrix after the sweep.

Pure and deterministic: no network, no model."""
from __future__ import annotations

from harness.coverage_model import CHECKS_BY_ID, CellStatus
from harness.coverage_tracker import _CONCLUSIVE, _LEG_CONFIRMATIONS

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


def fed_outcomes(tracker, fed: list[dict], sweep_outcomes: list[dict], skipped: list[dict]) -> list[dict]:
    """Each fed gap with its outcome: "tested" (the cell now holds a conclusive verdict)
    or "still_untested", and what the worklist did with its endpoint ("investigated",
    a skip reason, or "not_reached")."""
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
        out.append(dict(g, outcome="tested" if tested else "still_untested",
                        status_after=cell.status.value if cell is not None else None,
                        worklist=node))
    return out


def report(cap: int, fed: list[dict], not_fed: list[dict], already_fed: int) -> dict:
    """The coverage section's gap_feedback entry."""
    by_reason: dict[str, int] = {}
    for g in not_fed:
        by_reason[g["reason"]] = by_reason.get(g["reason"], 0) + 1
    return {"cap": cap, "fed": fed, "not_fed": not_fed, "not_fed_by_reason": by_reason,
            "already_fed": already_fed,
            "still_untested": sum(1 for g in fed if g.get("outcome") == "still_untested")}
