"""report_negatives.py -- the report's "Tested Clean" section and its zero-findings result.

A precise negative is a statement the harness can back: class X was tested on Y
with Z and came back clean. Two sources only:

- a CONTROLLED_NEGATIVE proof (an executed comparison whose control held) bound
  to a finding of this host: "<class> tested on <METHOD url> with <validator>";
- a coverage category the store derives as `tested_clean` (store.coverage_report:
  a validation run that rejected / did not confirm the class).

An inconclusive, blocked or errored attempt is never listed: it tested nothing
to a conclusion. A run with zero findings states that as its result, together
with what was tested clean, so "nothing found" is never confused with "nothing
reported".
"""
from __future__ import annotations

CONTROLLED_NEGATIVE = "controlled_negative"


def _proven_by(proof: dict) -> str:
    from harness.evidence import proven_by_of_dict
    return proven_by_of_dict(proof)


def tested_clean_entries(findings: list[dict], proofs_by_case: dict | None = None,
                         coverage: list[dict] | None = None) -> list[dict]:
    """The precise negatives, one dict per (class, target, tested_with):
    {"vulnerability_class", "target", "tested_with", "basis", "proven_by", "detail"}."""
    out: list[dict] = []
    seen: set[tuple] = set()
    for finding in findings or ():
        case_id = finding.get("case_id") or ""
        for proof in (proofs_by_case or {}).get(case_id, ()) if case_id else ():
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
        if cell.get("status") != "tested_clean":
            continue
        evidence = cell.get("evidence") or {}
        key = (cell.get("category") or "", "host", "coverage validation run")
        if key in seen:
            continue
        seen.add(key)
        out.append({"vulnerability_class": key[0], "target": "the host",
                    "tested_with": f"validation run {evidence.get('validation_run_id', '?')}",
                    "basis": "coverage cell", "proven_by": "",
                    "detail": evidence.get("summary") or ""})
    return sorted(out, key=lambda e: (e["vulnerability_class"], e["target"], e["tested_with"]))


def _entry_line(entry: dict) -> str:
    from harness import issues
    how = entry["basis"] + (f"; proven {entry['proven_by']}" if entry.get("proven_by") else "")
    line = (f"- **{entry['vulnerability_class'] or 'unclassified'}** tested on "
            f"`{entry['target']}` with {entry['tested_with']}: clean ({how})")
    if entry.get("detail"):
        line += f" -- {' '.join(str(entry['detail']).split())[:200]}"
    return issues.redact(line)


def render_tested_clean(entries: list[dict], *, findings_count: int) -> list[str]:
    """The report lines: a zero-findings result when there are no findings, then
    the "Tested Clean" section when anything was tested clean."""
    lines: list[str] = []
    if findings_count == 0:
        lines.append("## Result: no findings")
        lines.append("")
        if entries:
            lines.append(f"This run recorded **zero findings**. That is the result: "
                         f"{len(entries)} class/target pair(s) were tested to a clean conclusion "
                         f"(listed below).")
        else:
            lines.append("This run recorded **zero findings**, and nothing was tested to a clean "
                         "conclusion either: zero findings here shows nothing was proven, not that "
                         "the host is clean.")
        lines.append("")
    if entries:
        lines.append("## Tested Clean")
        lines.append("")
        lines.append("_Each line is a test the harness ran to a clean conclusion: an executed "
                     "comparison whose control held, or a validation run that did not confirm the "
                     "class. Inconclusive, blocked and errored attempts are not listed._")
        lines.append("")
        lines.extend(_entry_line(entry) for entry in entries)
        lines.append("")
    return lines
