"""coverage_status.py -- what the stored validation runs of one category add up to.

store.coverage_report reads the rows; this module decides the status. Pure: no
database, no network. The rules:

- One stored run holds one or more LEGS: one check of one input of one request
  (`leg_of`; the validation_run_legs table). A row written before legs were stored is one
  leg whose control is unknown.
- Only the newest leg of an input counts, so an older clean result never hides a newer
  error or inconclusive one. A skipped leg tested nothing and replaces nothing.
- A leg is clean only when it did not confirm AND its control held
  (control_outcome.CONTROL_HELD, which also says the whole case was covered).
- The category is `tested_clean` when every leg is clean and no planned test is left
  unrun, `partly_tested` when something was tested and something was not, `blocked` when
  every attempt failed. `tested` and `not_tested` name the inputs on each side.
"""
from __future__ import annotations

import json
from typing import Any, NamedTuple

from harness.control_outcome import (CONTROL_FAILED, CONTROL_NOT_RUN, INCONCLUSIVE,
                                     NAMED_PARAMETER_UNTESTED, PARTIAL_COVERAGE, control_state)

NEGATIVE_STATUSES = frozenset({"rejected", "not_confirmed"})
_WHY_NOT_CLEAN = {
    CONTROL_FAILED: "the control request did not behave, so the negative says nothing",
    CONTROL_NOT_RUN: "the control was not run",
    INCONCLUSIVE: "the control was inconclusive",
    NAMED_PARAMETER_UNTESTED: "the named parameter was not tested",
    PARTIAL_COVERAGE: "only part of the inputs was tested",
}
_NO_CONTROL = "nothing was confirmed, but no held control is recorded"
_DETAIL_LIMIT = 200


class RunRow(NamedTuple):
    """One test plan joined to one of its validation runs (run_id None: never run)."""
    plan_id: str
    url: str
    capability: str
    run_id: int | None
    status: str
    confirmed: bool
    summary: str
    legs_json: str
    note: str = ""


def leg_of(result: Any, *, method: str = "", parameter: str = "", location: str = "",
           principal_id: str = "") -> dict:
    """The stored leg of a validator result (ValidationResult or ValidationReport)."""
    return {"method": (method or "").upper(), "parameter": parameter or "", "location": location or "",
            "principal_id": principal_id or "", "status": str(getattr(result, "status", "") or ""),
            "control_outcome": str(getattr(result, "control_outcome", "") or ""),
            "summary": str(getattr(result, "summary", "") or "")[:_DETAIL_LIMIT]}


def _named(row: RunRow) -> list[dict]:
    try:
        stored = json.loads(row.legs_json or "[]")
    except ValueError:
        return []
    return [leg for leg in stored if isinstance(leg, dict)] if isinstance(stored, list) else []


def _legs(row: RunRow) -> list[dict]:
    return _named(row) or [{"status": row.status, "summary": row.summary}]


def _why_not_clean(leg: dict) -> str:
    """"" for a clean leg, else why it does not show the input is clean."""
    status = str(leg.get("status") or "")
    if status in NEGATIVE_STATUSES:
        outcome = str(leg.get("control_outcome") or "")
        return "" if control_state(outcome) == "held" else _WHY_NOT_CLEAN.get(outcome, _NO_CONTROL)
    return {"error": "the attempt failed", "skipped": "the check was skipped"}.get(
        status, f"the attempt ended {status or 'without a status'}")


def _entry(row: RunRow, leg: dict) -> dict:
    target = " ".join(p for p in (str(leg.get("method") or ""), row.url) if p)
    return {"target": target, "url": row.url, "parameter": str(leg.get("parameter") or ""),
            "principal_id": str(leg.get("principal_id") or ""), "capability": row.capability,
            "plan_id": row.plan_id, "validation_run_id": row.run_id,
            "detail": str(leg.get("summary") or "")[:_DETAIL_LIMIT]}


def summarize(rows: list[RunRow]) -> dict | None:
    """The {status, reason, evidence, tested, not_tested} cell of a category with no
    confirmed or supported run; None when no row says anything. `rows` newest run first."""
    newest: dict[tuple, tuple[RunRow, dict]] = {}
    seen: set[str] = set()
    for row in rows:
        # A run that names no input is about the whole plan: any newer run of it replaces it.
        if row.run_id is None or (row.plan_id in seen and not _named(row)):
            continue
        if row.status != "skipped":
            seen.add(row.plan_id)
        for leg in _legs(row):
            key = (row.plan_id, leg.get("location") or "", leg.get("parameter") or "",
                   leg.get("principal_id") or "")
            held = newest.get(key)
            if held is None or (held[1].get("status") == "skipped" and leg.get("status") != "skipped"):
                newest[key] = (row, leg)
    if not newest:
        return None
    clean, untested, attempted, errors = [], [], [], []
    for row, leg in newest.values():
        entry, why = _entry(row, leg), _why_not_clean(leg)
        if not why:
            clean.append(entry)
            continue
        untested.append({**entry, "why": why})
        if leg.get("status") in NEGATIVE_STATUSES:
            attempted.append(entry)
        elif leg.get("status") == "error":
            errors.append(entry)
    ran = {row.plan_id for row in rows if row.run_id is not None}
    for row in rows:
        if row.plan_id not in ran:
            untested.append({**_entry(row, {}), "why": row.note or "planned, never run"})
    if clean or attempted:
        status = "partly_tested" if untested else "tested_clean"
        lead = (clean or attempted)[0]
    else:
        status, lead = ("blocked", errors[0]) if errors else ("not_tested", untested[0])
    cell: dict = {"status": status, "tested": clean, "not_tested": untested, "evidence":
                  {"plan_id": lead["plan_id"], "validation_run_id": lead["validation_run_id"],
                   "summary": lead["detail"]}}
    if status == "partly_tested":
        cell["reason"] = (f"{len(clean)} input(s) tested clean with a control that held; "
                          f"{len(untested)} not shown clean")
    elif status == "blocked":
        cell["reason"] = lead["detail"]
    elif status == "not_tested":
        cell["reason"] = f"{len(newest)} attempt(s) reached no result: {untested[0]['why']}"
    return cell
