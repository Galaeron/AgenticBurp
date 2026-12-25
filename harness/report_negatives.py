"""report_negatives.py -- the report's "Tested Clean" section and its zero-findings result.

A precise negative is a statement the harness can back: class X was tested on Y
with Z and came back clean. Two sources only:

- a CONTROLLED_NEGATIVE proof (an executed comparison whose control held) bound
  to a finding of this host: "<class> tested on <METHOD url> with <validator>";
- an input the store's coverage ledger holds as clean (store.coverage_report: a
  validation run that did not confirm the class and whose control held).

A result a newer attempt of the same check replaced is not listed, and neither is an
inconclusive, blocked or errored attempt: it tested nothing to a conclusion. What a
partly tested category left open is listed apart, in "Not Fully Tested". A report with
zero findings states that as its result, together with what the latest run did (never
ran, stopped early, sent nothing) and what was tested clean.
"""
from __future__ import annotations

CONTROLLED_NEGATIVE = "controlled_negative"


def _proven_by(proof: dict) -> str:
    from harness.evidence import proven_by_of_dict
    return proven_by_of_dict(proof)


def within_scope(coverage: list[dict], urls: set[str]) -> list[dict]:
    """`coverage` for a report whose findings lie on `urls`. The plans behind it are stored
    per host, so an input on another URL may belong to another engagement or captured
    user: it is still counted, without its URL, parameter, principal or detail."""
    def shown(leg: dict) -> dict:
        if leg.get("url") in urls:
            return leg
        return {"target": "an input outside this report's findings", "why": leg.get("why") or "",
                "validation_run_id": leg.get("validation_run_id")}
    return [{**cell, **{side: [shown(leg) for leg in cell.get(side) or ()]
                        for side in ("tested", "not_tested") if side in cell}} for cell in coverage]


def _clean_legs(cell: dict) -> list[dict]:
    """The clean inputs of a coverage cell; the host as a whole when a clean cell names none."""
    evidence = cell.get("evidence") or {}
    return cell.get("tested") or ([{"target": "the host", "detail": evidence.get("summary"),
                                    "validation_run_id": evidence.get("validation_run_id", "?")}]
                                  if cell["status"] == "tested_clean" else [])


def _newest_by_validator(proofs) -> list[dict]:
    """Each validator's newest attempt: an older negative never outlives a later result."""
    return list({p.get("validator") or "": p
                 for p in sorted(proofs, key=lambda p: p.get("created_at") or 0)}.values())


def tested_clean_entries(findings: list[dict], proofs_by_case: dict | None = None,
                         coverage: list[dict] | None = None) -> list[dict]:
    """The precise negatives, one dict per (class, target, tested_with):
    {"vulnerability_class", "target", "tested_with", "basis", "proven_by", "detail"}."""
    out: list[dict] = []
    seen: set[tuple] = set()
    for finding in findings or ():
        case_id = finding.get("case_id") or ""
        if finding.get("confirmed"):
            continue
        for proof in _newest_by_validator((proofs_by_case or {}).get(case_id, ()) if case_id else ()):
            if proof.get("verdict") != CONTROLLED_NEGATIVE:
                continue
            target = " ".join(p for p in ((finding.get("method") or "").upper(),
                                          finding.get("url") or "") if p)
            key = (finding.get("vulnerability_class") or "", target, proof.get("validator") or "")
            if key in seen:
                continue
            seen.add(key)
            out.append({"vulnerability_class": key[0], "target": target or "(no target recorded)",
                        "tested_with": key[2] or "(validator not recorded)",
                        "basis": "controlled negative", "proven_by": _proven_by(proof),
                        "detail": proof.get("observed_result") or ""})
    for cell in coverage or ():
        if cell.get("status") not in ("tested_clean", "partly_tested"):
            continue
        for leg in _clean_legs(cell):
            target = _leg_target(leg)
            key = (cell.get("category") or "", target, "coverage validation run")
            if key in seen:
                continue
            seen.add(key)
            out.append({"vulnerability_class": key[0], "target": target,
                        "tested_with": f"validation run {leg.get('validation_run_id', '?')}",
                        "basis": "coverage cell", "proven_by": "", "detail": leg.get("detail") or ""})
    return sorted(out, key=lambda e: (e["vulnerability_class"], e["target"], e["tested_with"]))


def _leg_target(leg: dict) -> str:
    parts = [leg.get("target") or "the host"]
    if leg.get("parameter"):
        parts.append(f"parameter {leg['parameter']}")
    if leg.get("principal_id"):
        parts.append(f"as {leg['principal_id']}")
    return ", ".join(parts)


def partly_tested_entries(coverage: list[dict] | None) -> list[dict]:
    """What the partly tested, blocked and attempted-without-result categories left open:
    {"vulnerability_class", "status", "target", "why", "detail"} per input."""
    return [{"vulnerability_class": cell.get("category") or "", "status": cell.get("status"),
             "target": _leg_target(leg), "why": leg.get("why") or "", "detail": leg.get("detail") or ""}
            for cell in coverage or () for leg in cell.get("not_tested") or ()]


_OPEN_LIST_CAP = 100


def render_partly_tested(entries: list[dict]) -> list[str]:
    """The "Not Fully Tested" section; no lines when nothing was left open."""
    from harness import issues
    if not entries:
        return []
    lines = ["## Not Fully Tested", "",
             "_These checks were planned or attempted and do not show that the input is clean._", ""]
    for entry in entries[:_OPEN_LIST_CAP]:
        line = f"- **{entry['vulnerability_class']}** on `{entry['target']}`: {entry['why']}"
        if entry["detail"]:
            line += f" -- {' '.join(str(entry['detail']).split())[:200]}"
        lines.append(issues.redact(line))
    if len(entries) > _OPEN_LIST_CAP:
        lines.append(f"- ... and {len(entries) - _OPEN_LIST_CAP} more")
    return [*lines, ""]


def _entry_line(entry: dict) -> str:
    from harness import issues
    how = entry["basis"] + (f"; proven {entry['proven_by']}" if entry.get("proven_by") else "")
    line = (f"- **{entry['vulnerability_class'] or 'unclassified'}** tested on "
            f"`{entry['target']}` with {entry['tested_with']}: clean ({how})")
    if entry.get("detail"):
        line += f" -- {' '.join(str(entry['detail']).split())[:200]}"
    return issues.redact(line)


def render_tested_clean(entries: list[dict], *, findings_count: int, run_state: str = "") -> list[str]:
    """The report lines: a zero-findings result when there are no findings, then
    the "Tested Clean" section when anything was tested clean. `run_state`
    (run_handoff.run_state_line) says what the latest run did when it did not finish."""
    lines: list[str] = []
    if findings_count == 0:
        lines += ["## Result: no findings", ""]
        if run_state:
            lines += [f"**{run_state}** Zero findings here is not a result about the host.", ""]
        if entries:
            lines.append(f"{'This report holds' if run_state else 'This run recorded'} **zero findings**. "
                         + ("" if run_state else "That is the result: ")
                         + f"{len(entries)} class/target pair(s) were tested to a clean conclusion "
                         f"(listed below){', in this or an earlier run' if run_state else ''}.")
        else:
            lines.append(f"{'This report holds' if run_state else 'This run recorded'} **zero findings**, "
                         "and nothing was tested to a clean "
                         "conclusion either: zero findings here shows nothing was proven, not that "
                         "the host is clean.")
        lines.append("")
    elif run_state:
        lines += ["## Run Status", "", f"**{run_state}** The findings above are not a full test of the host.", ""]
    if entries:
        lines.append("## Tested Clean")
        lines.append("")
        lines.append("_Each line is a test the harness ran to a clean conclusion: an executed "
                     "comparison that did not confirm the class and whose control held. Partial, "
                     "inconclusive, blocked and errored attempts are not listed._")
        lines.append("")
        lines.extend(_entry_line(entry) for entry in entries)
        lines.append("")
    return lines
